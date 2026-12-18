// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package routing

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/armon/go-radix"
	"github.com/go-viper/mapstructure/v2"
	"github.com/hashicorp/go-hclog"
	metrics "github.com/hashicorp/go-metrics/compat"
	"github.com/hashicorp/go-secure-stdlib/strutil"
	"github.com/openbao/openbao/sdk/v2/helper/consts"
	"github.com/openbao/openbao/sdk/v2/helper/salt"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/openbao/openbao/v2/internal/helper/namespace"
	"github.com/openbao/openbao/v2/internal/vault/barrier"
)

var deniedPassthroughRequestHeaders = []string{
	consts.AuthHeaderName,
}

// matches when '+' is next to a non-slash char
var wcAdjacentNonSlashRegEx = regexp.MustCompile(`\+[^/]|[^/]\+`).MatchString

// Router is used to do prefix based routing of a request to a logical backend
type Router struct {
	l                  sync.RWMutex
	reserved           *radix.Tree
	root               *radix.Tree
	namespaces         *radix.Tree
	mountUUIDCache     *radix.Tree
	mountAccessorCache *radix.Tree
	tokenStoreSaltFunc func(context.Context) (*salt.Salt, error)
	// storagePrefix maps the prefix used for storage (ala the BarrierView)
	// to the backend. This is used to map a key back into the backend that owns it.
	// For example, logical/uuid1/foobar -> secrets/ (kv backend) + foobar
	storagePrefix *radix.Tree
	logger        hclog.Logger

	relativePaths bool
}

// NewRouter returns a new router
func NewRouter(logger hclog.Logger, relativePaths bool) *Router {
	if logger == nil {
		logger = hclog.NewNullLogger()
	}
	r := &Router{
		root:               radix.New(),
		reserved:           radix.New(),
		namespaces:         radix.New(),
		mountUUIDCache:     radix.New(),
		mountAccessorCache: radix.New(),
		storagePrefix:      radix.New(),
		logger:             logger,
		relativePaths:      relativePaths,
	}
	return r
}

// RouteEntry is used to represent a mount point in the router
type RouteEntry struct {
	sync.RWMutex
	tainted       bool
	Backend       logical.Backend
	MountEntry    *MountEntry
	StorageView   barrier.View
	StoragePrefix string
	rootPaths     atomic.Pointer[radix.Tree]
	loginPaths    atomic.Pointer[loginPathsEntry]
}

type wildcardPath struct {
	// this sits in the hot path of requests so we are micro-optimizing by
	// storing pre-split slices of path segments
	segments []string
	isPrefix bool
}

// loginPathsEntry is used to hold the routeEntry loginPaths
type loginPathsEntry struct {
	paths         *radix.Tree
	wildcardPaths []wildcardPath
}

type ValidateMountResponse struct {
	MountType     string `json:"mount_type" mapstructure:"mount_type"`
	MountAccessor string `json:"mount_accessor" mapstructure:"mount_accessor"`
	MountPath     string `json:"mount_path" mapstructure:"mount_path"`
	MountLocal    bool   `json:"mount_local" mapstructure:"mount_local"`
}

func (r *Router) Reset() {
	r.l.Lock()
	defer r.l.Unlock()
	r.root = radix.New()
	r.reserved = radix.New()
	r.namespaces = radix.New()
	r.mountUUIDCache = radix.New()
	r.mountAccessorCache = radix.New()
	r.storagePrefix = radix.New()
}

func (r *Router) GetRecords(tag string) ([]map[string]any, error) {
	r.l.RLock()
	defer r.l.RUnlock()
	var data []map[string]any
	var tree *radix.Tree
	switch tag {
	case "root":
		tree = r.root
	case "uuid":
		tree = r.mountUUIDCache
	case "accessor":
		tree = r.mountAccessorCache
	case "storage":
		tree = r.storagePrefix
	default:
		return nil, logical.ErrUnsupportedPath
	}
	for _, v := range tree.ToMap() {
		info := v.(Deserializable).Deserialize()
		data = append(data, info)
	}
	return data, nil
}

func (entry *RouteEntry) Deserialize() map[string]any {
	entry.RLock()
	defer entry.RUnlock()
	ret := map[string]any{
		"tainted":        entry.tainted,
		"storage_prefix": entry.StoragePrefix,
	}
	maps.Copy(ret, entry.MountEntry.Deserialize())
	return ret
}

// SaltID is used to apply a salt and hash to an ID to make sure its not reversible
func (re *RouteEntry) SaltID(id string) string {
	return salt.SaltID(re.MountEntry.UUID, id, salt.SHA1Hash)
}

func (re *RouteEntry) SetRootPaths(tree *radix.Tree) {
	re.rootPaths.Store(tree)
}

func (re *RouteEntry) SetLoginPaths(lp *loginPathsEntry) {
	re.loginPaths.Store(lp)
}

// ValidateMountByAccessor returns the mount type and ID for a given mount
// accessor
func (r *Router) ValidateMountByAccessor(accessor string) *ValidateMountResponse {
	if accessor == "" {
		return nil
	}

	mountEntry := r.MatchingMountByAccessor(accessor)
	if mountEntry == nil {
		return nil
	}

	mountPath := mountEntry.Path
	if mountEntry.Table == CredentialTableType {
		mountPath = CredentialRoutePrefix + mountPath
	}

	return &ValidateMountResponse{
		MountAccessor: mountEntry.Accessor,
		MountType:     mountEntry.Type,
		MountPath:     mountPath,
		MountLocal:    mountEntry.Local,
	}
}

// Mount is used to expose a logical backend at a given prefix, using a unique salt,
// and the barrier view for that path.
func (r *Router) Mount(backend logical.Backend, prefix string, mountEntry *MountEntry, storageView barrier.View) error {
	r.l.Lock()
	defer r.l.Unlock()

	if existing := r.mountConflict(mountEntry.Namespace, prefix); existing != "" {
		return fmt.Errorf("path in use at %q", existing)
	}

	// prepend namespace
	prefix = mountEntry.Namespace.Path + prefix

	re, err := newRouteEntry(backend, prefix, mountEntry, storageView)
	if err != nil {
		return err
	}

	r.insert(prefix, re)
	return nil
}

// Reserve is like Mount, but allows additional steps to occur between ensuring
// that a mount if conflict-free and preparing a RouteEntry and ultimately
// mounting it.
func (r *Router) Reserve(backend logical.Backend, prefix string, mountEntry *MountEntry, storageView barrier.View) (func(), func(), error) {
	r.l.Lock()
	defer r.l.Unlock()

	if existing := r.mountConflict(mountEntry.Namespace, prefix); existing != "" {
		return nil, nil, fmt.Errorf("path in use at %q", existing)
	}

	// prepend namespace
	prefix = mountEntry.Namespace.Path + prefix

	re, err := newRouteEntry(backend, prefix, mountEntry, storageView)
	if err != nil {
		return nil, nil, err
	}

	r.reserved.Insert(prefix, nil)

	var done bool

	mount := func() {
		r.l.Lock()
		defer r.l.Unlock()

		if done {
			return
		}
		done = true

		r.insert(prefix, re)
		r.reserved.Delete(prefix)
	}

	cancel := func() {
		r.l.Lock()
		defer r.l.Unlock()

		if done {
			return
		}
		done = true

		r.reserved.Delete(prefix)
	}

	return mount, cancel, nil
}

// newRouteEntry builds a RouteEntry.
func newRouteEntry(backend logical.Backend, prefix string, mountEntry *MountEntry, storageView barrier.View) (*RouteEntry, error) {
	// Build the paths
	paths := new(logical.Paths)
	if backend != nil {
		specialPaths := backend.SpecialPaths()
		if specialPaths != nil {
			paths = specialPaths
		}
	}

	// Create a mount entry
	re := &RouteEntry{
		tainted:       mountEntry.Tainted,
		Backend:       backend,
		MountEntry:    mountEntry,
		StoragePrefix: storageView.Prefix(),
		StorageView:   storageView,
	}
	re.rootPaths.Store(PathsToRadix(paths.Root))
	loginPathsEntry, err := ParseUnauthenticatedPaths(paths.Unauthenticated)
	if err != nil {
		return nil, err
	}
	re.loginPaths.Store(loginPathsEntry)

	switch {
	case prefix == "":
		return nil, fmt.Errorf("missing prefix to be used for router entry; mount_path: %q, mount_type: %q", re.MountEntry.Path, re.MountEntry.Type)
	case re.StoragePrefix == "":
		return nil, fmt.Errorf("missing storage view prefix; mount_path: %q, mount_type: %q", re.MountEntry.Path, re.MountEntry.Type)
	case re.MountEntry.UUID == "":
		return nil, fmt.Errorf("missing mount identifier; mount_path: %q, mount_type: %q", re.MountEntry.Path, re.MountEntry.Type)
	case re.MountEntry.Accessor == "":
		return nil, fmt.Errorf("missing mount accessor; mount_path: %q, mount_type: %q", re.MountEntry.Path, re.MountEntry.Type)
	}

	return re, nil
}

// insert adds a RouteEntry to the Router's various indices.
func (r *Router) insert(prefix string, re *RouteEntry) {
	r.root.Insert(prefix, re)
	r.storagePrefix.Insert(re.StoragePrefix, re)
	r.mountUUIDCache.Insert(re.MountEntry.UUID, re.MountEntry)
	r.mountAccessorCache.Insert(re.MountEntry.Accessor, re.MountEntry)
}

// Unmount is used to remove a logical backend from a given prefix
func (r *Router) Unmount(ctx context.Context, prefix string) error {
	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return err
	}
	prefix = ns.Path + prefix

	r.l.Lock()
	defer r.l.Unlock()

	// Fast-path out if the backend doesn't exist
	raw, ok := r.root.Get(prefix)
	if !ok {
		return nil
	}

	// Call backend's Cleanup routine
	re := raw.(*RouteEntry)
	re.Lock()
	defer re.Unlock()

	if re.Backend != nil {
		re.Backend.Cleanup(ctx)
	}

	// Purge from the radix trees
	r.root.Delete(prefix)
	r.storagePrefix.Delete(re.StoragePrefix)
	r.mountUUIDCache.Delete(re.MountEntry.UUID)
	r.mountAccessorCache.Delete(re.MountEntry.Accessor)

	return nil
}

// Remount is used to change the mount location of a logical backend
func (r *Router) Remount(ctx context.Context, src, dst string, callback func(*RouteEntry) error) error {
	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return err
	}
	src = ns.Path + src
	dst = ns.Path + dst

	r.l.Lock()
	defer r.l.Unlock()

	// Check for existing mount
	raw, ok := r.root.Get(src)
	if !ok {
		return fmt.Errorf("no mount at %q", src)
	}

	if callback != nil {
		err = callback(raw.(*RouteEntry))
		if err != nil {
			return fmt.Errorf("unable to update route entry: %w", err)
		}
	}

	// Update the mount point
	r.root.Delete(src)
	r.root.Insert(dst, raw)
	return nil
}

// Taint is used to mark a path as tainted. This means only RollbackOperation
// RevokeOperation requests are allowed to proceed
func (r *Router) Taint(ctx context.Context, path string) error {
	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return err
	}
	path = ns.Path + path

	r.l.Lock()
	defer r.l.Unlock()
	_, raw, ok := r.root.LongestPrefix(path)
	if ok {
		re := raw.(*RouteEntry)
		re.Lock()
		re.tainted = true
		re.Unlock()
	}
	return nil
}

// Untaint is used to unmark a path as tainted.
func (r *Router) Untaint(ctx context.Context, path string) error {
	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return err
	}
	path = ns.Path + path

	r.l.Lock()
	defer r.l.Unlock()
	_, raw, ok := r.root.LongestPrefix(path)
	if ok {
		re := raw.(*RouteEntry)
		re.Lock()
		re.tainted = false
		re.Unlock()
	}
	return nil
}

// MountNamespace announces a namespace to the router, ensuring it does not
// overlap with any existing mounts or namespaces.
func (r *Router) MountNamespace(ns *namespace.Namespace) error {
	r.l.Lock()
	defer r.l.Unlock()

	var err error

	r.root.WalkPrefix(ns.Path, func(path string, v any) bool {
		err = fmt.Errorf("cannot mount namespace over existing mount %q", path)
		return true
	})
	if err != nil {
		return err
	}

	r.reserved.WalkPrefix(ns.Path, func(path string, v any) bool {
		err = fmt.Errorf("cannot mount namespace over reserved mount %q", path)
		return true
	})
	if err != nil {
		return err
	}

	if _, exists := r.namespaces.Insert(ns.Path, nil); exists {
		return fmt.Errorf("router already tracks namespace %q", ns.Path)
	}

	return nil
}

// UnmountNamespace announces that a namespace was removed.
func (r *Router) UnmountNamespace(ns *namespace.Namespace) error {
	r.l.Lock()
	defer r.l.Unlock()

	if _, exists := r.namespaces.Delete(ns.Path); !exists {
		return fmt.Errorf("router does not track namespace %q", ns.Path)
	}

	return nil
}

func (r *Router) MatchingMountByUUID(mountID string) *MountEntry {
	if mountID == "" {
		return nil
	}

	r.l.RLock()

	_, raw, ok := r.mountUUIDCache.LongestPrefix(mountID)
	if !ok {
		r.l.RUnlock()
		return nil
	}

	r.l.RUnlock()
	return raw.(*MountEntry)
}

// MatchingMountByAccessor returns the MountEntry by accessor lookup
func (r *Router) MatchingMountByAccessor(mountAccessor string) *MountEntry {
	if mountAccessor == "" {
		return nil
	}

	r.l.RLock()

	_, raw, ok := r.mountAccessorCache.LongestPrefix(mountAccessor)
	if !ok {
		r.l.RUnlock()
		return nil
	}

	r.l.RUnlock()
	return raw.(*MountEntry)
}

// MatchingMount returns the mount prefix that would be used for a path
func (r *Router) MatchingMount(ctx context.Context, path string) string {
	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return ""
	}
	r.l.RLock()
	defer r.l.RUnlock()
	return r.matchingMountInternal(ns, path)
}

// matchingPrefixInternal returns an exact mount path match.
func (r *Router) matchingMountInternal(ns *namespace.Namespace, path string) string {
	path = ns.Path + path

	mount, _, ok := r.root.LongestPrefix(path)
	if !ok {
		return ""
	}
	return mount
}

// matchingPrefixInternal returns a mount prefix that a path may be a part of.
func (r *Router) matchingPrefixInternal(ns *namespace.Namespace, path string) string {
	path = ns.Path + path

	var existing string
	r.root.WalkPrefix(path, func(existingPath string, v any) bool {
		existing = existingPath
		return true
	})
	return existing
}

// matchingReservationInternal returns a reserved mount prefix that a path may
// be a part of.
func (r *Router) matchingReservationInternal(ns *namespace.Namespace, path string) string {
	path = ns.Path + path

	mount, _, ok := r.reserved.LongestPrefix(path)
	if ok {
		return mount
	}

	var existing string
	r.reserved.WalkPrefix(path, func(existingPath string, v any) bool {
		existing = existingPath
		return true
	})

	return existing
}

// matchingNamespaceInternal returns a namespace prefix that a path may be a
// part of.
func (r *Router) matchingNamespaceInternal(ns *namespace.Namespace, path string) string {
	// Ensure comparisons are done against absolute paths within the
	// current namespace context, consistent with other matching helpers.
	// Without this, a mount path that matches the current namespace name
	// (e.g., mounting "team14/" inside namespace "team14/") would be
	// incorrectly detected as conflicting with the namespace itself.
	path = ns.Path + path

	if existing, _, ok := r.namespaces.LongestPrefix(path); ok && len(existing) > len(ns.Path) {
		return existing
	}

	return ""
}

// MountConflict determines if there are potential path conflicts
func (r *Router) MountConflict(ctx context.Context, path string) string {
	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return ""
	}

	r.l.RLock()
	defer r.l.RUnlock()

	return r.mountConflict(ns, path)
}

func (r *Router) mountConflict(ns *namespace.Namespace, path string) string {
	if match := r.matchingMountInternal(ns, path); match != "" {
		return match
	}
	if match := r.matchingPrefixInternal(ns, path); match != "" {
		return match
	}
	if match := r.matchingReservationInternal(ns, path); match != "" {
		return match
	}
	if match := r.matchingNamespaceInternal(ns, path); match != "" {
		return match
	}
	return ""
}

// MatchingStorageByAPIPath/StoragePath returns the storage used for
// API/Storage paths respectively
func (r *Router) MatchingStorageByAPIPath(ctx context.Context, path string) logical.Storage {
	return r.matchingStorage(ctx, path, true)
}

func (r *Router) MatchingStorageByStoragePath(ctx context.Context, path string) logical.Storage {
	return r.matchingStorage(ctx, path, false)
}

func (r *Router) matchingStorage(ctx context.Context, path string, apiPath bool) logical.Storage {
	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return nil
	}
	path = ns.Path + path

	var raw any
	var ok bool
	r.l.RLock()
	if apiPath {
		_, raw, ok = r.root.LongestPrefix(path)
	} else {
		_, raw, ok = r.storagePrefix.LongestPrefix(path)
	}
	r.l.RUnlock()
	if !ok {
		return nil
	}
	return raw.(*RouteEntry).StorageView
}

// MatchingMountEntry returns the MountEntry used for a path
func (r *Router) MatchingMountEntry(ctx context.Context, path string) *MountEntry {
	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return nil
	}
	path = ns.Path + path

	r.l.RLock()
	_, raw, ok := r.root.LongestPrefix(path)
	r.l.RUnlock()
	if !ok {
		return nil
	}
	return raw.(*RouteEntry).MountEntry
}

// MatchingBackend returns the backend used for a path
func (r *Router) MatchingBackend(ctx context.Context, path string) logical.Backend {
	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return nil
	}
	path = ns.Path + path

	return r.matchingBackend(path)
}

func (r *Router) matchingBackend(path string) logical.Backend {
	r.l.RLock()
	_, raw, ok := r.root.LongestPrefix(path)
	r.l.RUnlock()
	if !ok {
		return nil
	}

	re := raw.(*RouteEntry)
	re.RLock()
	defer re.RUnlock()

	return re.Backend
}

// MatchingSystemView returns the SystemView used for a path
func (r *Router) MatchingSystemView(ctx context.Context, path string) logical.SystemView {
	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return nil
	}
	path = ns.Path + path

	r.l.RLock()
	_, raw, ok := r.root.LongestPrefix(path)
	r.l.RUnlock()
	if !ok || raw.(*RouteEntry).Backend == nil {
		return nil
	}
	return raw.(*RouteEntry).Backend.System()
}

func (r *Router) MatchingMountByAPIPath(ctx context.Context, path string) string {
	re, _ := r.matchingRouteEntryByPath(ctx, path, true)
	if re == nil {
		return ""
	}

	re.RLock()
	defer re.RUnlock()

	return re.MountEntry.Path
}

// MatchingStoragePrefixByAPIPath the storage prefix for the given api path
func (r *Router) MatchingStoragePrefixByAPIPath(ctx context.Context, path string) (string, bool) {
	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return "", false
	}
	path = ns.Path + path

	re, found := r.matchingRouteEntryByPath(ctx, path, true)
	if !found {
		return "", false
	}

	re.RLock()
	defer re.RUnlock()

	return re.StoragePrefix, true
}

// MatchingAPIPrefixByStoragePath the api path information for the given storage path
func (r *Router) MatchingAPIPrefixByStoragePath(ctx context.Context, path string) (*namespace.Namespace, string, string, bool) {
	re, found := r.matchingRouteEntryByPath(ctx, path, false)
	if !found {
		return nil, "", "", found
	}

	re.RLock()
	defer re.RUnlock()

	mountPath := re.MountEntry.Path
	// Add back the prefix for credential backends
	if strings.HasPrefix(path, barrier.CredentialBarrierPrefix) {
		mountPath = CredentialRoutePrefix + mountPath
	}

	return re.MountEntry.Namespace, mountPath, re.StoragePrefix, found
}

func (r *Router) matchingRouteEntryByPath(ctx context.Context, path string, apiPath bool) (*RouteEntry, bool) {
	var raw any
	var ok bool
	r.l.RLock()
	if apiPath {
		_, raw, ok = r.root.LongestPrefix(path)
	} else {
		_, raw, ok = r.storagePrefix.LongestPrefix(path)
	}
	r.l.RUnlock()
	if !ok {
		return nil, false
	}

	// Extract the mount path and storage prefix
	re := raw.(*RouteEntry)
	return re, true
}

// Route is used to route a given request
func (r *Router) Route(ctx context.Context, req *logical.Request) (*logical.Response, error) {
	resp, allowedResponseHeaders, _, _, err := r.routeCommon(ctx, req, false)
	resp, err = evalRecursiveCallback(resp, err)

	// To note: We bubble up allowedResponseHeaders from routeCommon such that
	// filtering is applied only after evaluating recursive callbacks, since
	// we'd be filtering against a stub response otherwise.
	if resp != nil {
		resp.Headers = filteredHeaders(resp.Headers, allowedResponseHeaders, nil)
	}

	return resp, err
}

// RecursiveCallbackKey is an internal escape hatch response field placed
// in req.Data to indicate that the backend did not return a final response
// but wants to recursively invoke request handling machinery to derive the
// actual response. Notably, if backends recursively invoked request handling
// themselves, we may incur a recursive read lock in the route entry.
const RecursiveCallbackKey = "recursive_callback"

// RecursiveCallback is type callback type that must be used as
// RecursiveCallbackKey's associated value.
type RecursiveCallback func() (*logical.Response, error)

func evalRecursiveCallback(resp *logical.Response, err error) (*logical.Response, error) {
	for resp != nil && err == nil {
		warnings := resp.Warnings

		callback, ok := resp.Data[RecursiveCallbackKey].(RecursiveCallback)
		if !ok {
			break
		}
		delete(resp.Data, RecursiveCallbackKey)

		resp, err = callback()

		if resp != nil {
			// Accumulate warnings across requests, in order of generation.
			resp.Warnings = append(warnings, resp.Warnings...)
		}
	}

	return resp, err
}

// RouteExistenceCheck is used to route a given existence check request
func (r *Router) RouteExistenceCheck(ctx context.Context, req *logical.Request) (*logical.Response, bool, bool, error) {
	resp, _, ok, exists, err := r.routeCommon(ctx, req, true)
	return resp, ok, exists, err
}

func (r *Router) routeCommon(ctx context.Context, req *logical.Request, existenceCheck bool) (*logical.Response, []string, bool, bool, error) {
	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return nil, nil, false, false, err
	}

	// Find the mount point
	r.l.RLock()
	adjustedPath := req.Path
	mount, raw, ok := r.root.LongestPrefix(ns.Path + adjustedPath)
	if !ok && !strings.HasSuffix(adjustedPath, "/") {
		// Re-check for a backend by appending a slash. This lets "foo" mean
		// "foo/" at the root level which is almost always what we want.
		adjustedPath += "/"
		mount, raw, ok = r.root.LongestPrefix(ns.Path + adjustedPath)
	}
	r.l.RUnlock()
	if !ok {
		return logical.ErrorResponse("no handler for route %q. route entry not found.", req.Path), nil, false, false, logical.ErrUnsupportedPath
	}
	req.Path = adjustedPath
	if !existenceCheck {
		defer metrics.MeasureSince([]string{
			"route", string(req.Operation),
			strings.ReplaceAll(mount, "/", "-"),
		}, time.Now())
	}
	re := raw.(*RouteEntry)

	// Grab a read lock on the route entry, this protects against the backend
	// being reloaded during a request. The exception is a renew request on the
	// token store; such a request will have already been routed through the
	// token store -> exp manager -> here so we need to not grab the lock again
	// or we'll be recursively grabbing it.
	if req.Operation != logical.RenewOperation || !strings.HasPrefix(req.Path, "auth/token/") {
		re.RLock()
		defer re.RUnlock()
	}

	// Filtered mounts will have a nil backend
	if re.Backend == nil {
		return logical.ErrorResponse("no handler for route %q. route entry found, but backend is nil.", req.Path), nil, false, false, logical.ErrUnsupportedPath
	}

	// If the path or namespace is tainted, we reject any operation
	// except for Rollback and Revoke
	if re.tainted || ns.Tainted {
		switch req.Operation {
		case logical.RevokeOperation, logical.RollbackOperation:
		default:
			return logical.ErrorResponse("no handler for route %q on namespace %q. route entry or namespace is tainted.", req.Path, ns.Path), nil, false, false, logical.ErrUnsupportedPath
		}
	}

	// Adjust the path to exclude the routing prefix
	originalPath := req.Path
	req.Path = strings.TrimPrefix(ns.Path+req.Path, mount)
	req.MountPoint = mount
	req.MountType = re.MountEntry.Type
	req.MountAccessor = re.MountEntry.Accessor
	req.SetMountRunningSha256(re.MountEntry.RunningSha256)
	req.SetMountRunningVersion(re.MountEntry.RunningVersion)
	req.SetMountIsExternalPlugin(re.MountEntry.IsExternalPlugin())
	req.SetMountClass(re.MountEntry.MountClass())

	if req.Path == "/" {
		req.Path = ""
	}

	// Attach the storage view for the request
	req.Storage = re.StorageView

	originalEntityID := req.EntityID

	// Hash the request token unless the request is being routed to the token
	// or system backend.
	clientToken := req.ClientToken
	switch {
	case strings.HasPrefix(originalPath, "auth/token/"):
	case strings.HasPrefix(originalPath, MountPathSystem):
	case strings.HasPrefix(originalPath, MountPathIdentity):
	case strings.HasPrefix(originalPath, MountPathCubbyhole):
		if req.Operation == logical.RollbackOperation {
			// Backend doesn't support this and it can't properly look up a
			// cubbyhole ID so just return here
			return nil, nil, false, false, nil
		}

		te := req.TokenEntry()

		if te == nil {
			return nil, nil, false, false, errors.New("nil token entry")
		}

		if te.Type != logical.TokenTypeService {
			return logical.ErrorResponse("cubbyhole operations are only supported by 'service' type tokens"), nil, false, false, nil
		}

		switch {
		case te.NamespaceID == namespace.RootNamespaceID && !strings.HasPrefix(req.ClientToken, consts.LegacyServiceTokenPrefix) &&
			!strings.HasPrefix(req.ClientToken, consts.ServiceTokenPrefix):
			// In order for the token store to revoke later, we need to have the same
			// salted ID, so we double-salt what's going to the cubbyhole backend
			salt, err := r.tokenStoreSaltFunc(ctx)
			if err != nil {
				return nil, nil, false, false, err
			}
			req.ClientToken = re.SaltID(salt.SaltID(req.ClientToken))

		default:
			if te.CubbyholeID == "" {
				return nil, nil, false, false, errors.New("empty cubbyhole id")
			}
			req.ClientToken = te.CubbyholeID
		}

	default:
		req.ClientToken = re.SaltID(req.ClientToken)
	}

	// Cache the pointer to the original connection object
	originalConn := req.Connection

	// Cache the identifier of the request
	originalReqID := req.ID

	// Cache the client token's number of uses in the request
	originalClientTokenRemainingUses := req.ClientTokenRemainingUses
	req.ClientTokenRemainingUses = 0

	originalMFACreds := req.MFACreds
	req.MFACreds = nil

	// Cache the headers
	headers := req.Headers
	req.Headers = nil

	// Cache the saved request SSC token
	inboundToken := req.InboundSSCToken

	// Ensure that the inbound token we cache in the
	// request during token creation isn't sent to backends
	req.InboundSSCToken = ""

	// Cache and remove original request data.
	reqOriginalPath := req.OriginalPath
	reqOriginalData := req.OriginalData
	req.OriginalPath = ""
	req.OriginalData = nil

	// Filter and add passthrough headers to the backend
	var passthroughRequestHeaders []string
	if rawVal, ok := re.MountEntry.SynthesizedConfigCache.Load("passthrough_request_headers"); ok {
		passthroughRequestHeaders = rawVal.([]string)
	}
	var allowedResponseHeaders []string
	if rawVal, ok := re.MountEntry.SynthesizedConfigCache.Load("allowed_response_headers"); ok {
		allowedResponseHeaders = rawVal.([]string)
	}

	if len(passthroughRequestHeaders) > 0 {
		req.Headers = filteredHeaders(headers, passthroughRequestHeaders, deniedPassthroughRequestHeaders)
	}

	// Cache the wrap info of the request
	var wrapInfo *logical.RequestWrapInfo
	if req.WrapInfo != nil {
		wrapInfo = &logical.RequestWrapInfo{
			TTL:      req.WrapInfo.TTL,
			Format:   req.WrapInfo.Format,
			SealWrap: req.WrapInfo.SealWrap,
		}
	}

	originalPolicyOverride := req.PolicyOverride
	reqTokenEntry := req.TokenEntry()
	req.SetTokenEntry(nil)

	// Reset the request before returning
	defer func() {
		req.Path = originalPath
		req.MountPoint = mount
		req.MountType = re.MountEntry.Type
		req.SetMountRunningSha256(re.MountEntry.RunningSha256)
		req.SetMountRunningVersion(re.MountEntry.RunningVersion)
		req.SetMountIsExternalPlugin(re.MountEntry.IsExternalPlugin())
		req.SetMountClass(re.MountEntry.MountClass())

		req.Connection = originalConn
		req.ID = originalReqID
		req.Storage = nil
		req.ClientToken = clientToken
		req.ClientTokenRemainingUses = originalClientTokenRemainingUses
		req.WrapInfo = wrapInfo
		req.Headers = headers
		req.PolicyOverride = originalPolicyOverride

		// This will be used for attaching the mount accessor for the identities
		// returned by the authentication backends
		req.MountAccessor = re.MountEntry.Accessor

		req.EntityID = originalEntityID

		req.MFACreds = originalMFACreds

		req.InboundSSCToken = inboundToken

		// Before resetting the tokenEntry, see if an ExternalID was added
		if req.TokenEntry() != nil && req.TokenEntry().ExternalID != "" {
			reqTokenEntry.ExternalID = req.TokenEntry().ExternalID
		}

		req.SetTokenEntry(reqTokenEntry)

		req.OriginalPath = reqOriginalPath
		req.OriginalData = reqOriginalData
	}()

	// Invoke the backend
	if existenceCheck {
		ok, exists, err := re.Backend.HandleExistenceCheck(ctx, req)
		return nil, nil, ok, exists, err
	} else {
		resp, err := re.Backend.HandleRequest(ctx, req)
		if resp != nil && resp.Auth != nil {
			// When a token gets renewed, the request hits this path and
			// reaches token store. Token store delegates the renewal to the
			// expiration manager. Expiration manager in-turn creates a
			// different logical request and forwards the request to the auth
			// backend that had initially authenticated the login request. The
			// forwarding to auth backend will make this code path hit for the
			// second time for the same renewal request. The accessors in the
			// Alias structs should be of the auth backend and not of the token
			// store. Therefore, avoiding the overwriting of accessors by
			// having a check for path prefix having "renew". This gets applied
			// for "renew" and "renew-self" requests.
			if !strings.HasPrefix(req.Path, "renew") {
				if resp.Auth.Alias != nil {
					resp.Auth.Alias.MountAccessor = re.MountEntry.Accessor
				}
				for _, alias := range resp.Auth.GroupAliases {
					alias.MountAccessor = re.MountEntry.Accessor
				}
			}

			switch re.MountEntry.Type {
			case MountTypeToken, MountTypeNSToken:
				// Nothing; we respect what the token store is telling us and
				// we don't allow tuning
			default:
				switch re.MountEntry.Config.TokenType {
				case logical.TokenTypeService, logical.TokenTypeBatch:
					resp.Auth.TokenType = re.MountEntry.Config.TokenType
				case logical.TokenTypeDefault, logical.TokenTypeDefaultService:
					switch resp.Auth.TokenType {
					case logical.TokenTypeDefault, logical.TokenTypeDefaultService, logical.TokenTypeService:
						resp.Auth.TokenType = logical.TokenTypeService
					default:
						resp.Auth.TokenType = logical.TokenTypeBatch
					}
				case logical.TokenTypeDefaultBatch:
					switch resp.Auth.TokenType {
					case logical.TokenTypeDefault, logical.TokenTypeDefaultBatch, logical.TokenTypeBatch:
						resp.Auth.TokenType = logical.TokenTypeBatch
					default:
						resp.Auth.TokenType = logical.TokenTypeService
					}
				}
			}
		}

		return resp, allowedResponseHeaders, false, false, err
	}
}

// RootPath checks if the given path requires root privileges
func (r *Router) RootPath(ctx context.Context, path string) bool {
	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return false
	}

	adjustedPath := ns.Path + path

	r.l.RLock()
	mount, raw, ok := r.root.LongestPrefix(adjustedPath)
	r.l.RUnlock()
	if !ok {
		return false
	}
	re := raw.(*RouteEntry)

	re.RLock()
	defer re.RUnlock()

	// Trim to get remaining path
	remain := strings.TrimPrefix(adjustedPath, mount)

	// Check the rootPaths of this backend
	rootPaths := re.rootPaths.Load()
	match, raw, ok := rootPaths.LongestPrefix(remain)
	if !ok {
		return false
	}
	prefixMatch := raw.(bool)

	// Handle the prefix match case
	if prefixMatch {
		return strings.HasPrefix(remain, match)
	}

	// Handle the exact match case
	return match == remain
}

// LoginPath checks if the given path is used for logins
// Matching Priority
//  1. prefix
//  2. exact
//  3. wildcard
func (r *Router) LoginPath(ctx context.Context, path string) bool {
	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return false
	}

	adjustedPath := ns.Path + path

	r.l.RLock()
	mount, raw, ok := r.root.LongestPrefix(adjustedPath)
	r.l.RUnlock()
	if !ok {
		return false
	}

	re := raw.(*RouteEntry)

	re.RLock()
	defer re.RUnlock()

	// Trim to get remaining path
	remain := strings.TrimPrefix(adjustedPath, mount)

	// Check the loginPaths of this backend
	pe := re.loginPaths.Load()
	match, raw, ok := pe.paths.LongestPrefix(remain)
	if !ok && len(pe.wildcardPaths) == 0 {
		// no match found
		return false
	}

	if ok {
		prefixMatch := raw.(bool)
		if prefixMatch {
			// Handle the prefix match case
			return strings.HasPrefix(remain, match)
		}
		if match == remain {
			// Handle the exact match case
			return true
		}
	}

	// check Login Paths containing wildcards
	reqPathParts := strings.Split(remain, "/")
	for _, w := range pe.wildcardPaths {
		if pathMatchesWildcardPath(reqPathParts, w.segments, w.isPrefix) {
			return true
		}
	}
	return false
}

// pathMatchesWildcardPath returns true if the path made up of the path slice
// matches the given wildcard path slice
func pathMatchesWildcardPath(path, wcPath []string, isPrefix bool) bool {
	if len(wcPath) == 0 {
		return false
	}

	if len(path) < len(wcPath) {
		// check if the path coming in is shorter; if so it can't match
		return false
	}
	if !isPrefix && len(wcPath) != len(path) {
		// If it's not a prefix we expect the same number of segments
		return false
	}

	for i, wcPathPart := range wcPath {
		switch {
		case wcPathPart == "+":
		case wcPathPart == path[i]:
		case isPrefix && i == len(wcPath)-1 && strings.HasPrefix(path[i], wcPathPart):
		default:
			// we encountered segments that did not match
			return false
		}
	}
	return true
}

func wildcardError(path, msg string) error {
	return fmt.Errorf("path %q: invalid use of wildcards %s", path, msg)
}

func isValidUnauthenticatedPath(path string) (bool, error) {
	switch {
	case strings.Count(path, "*") > 1:
		return false, wildcardError(path, "(multiple '*' is forbidden)")
	case strings.Contains(path, "+*"):
		return false, wildcardError(path, "('+*' is forbidden)")
	case strings.Contains(path, "*") && path[len(path)-1] != '*':
		return false, wildcardError(path, "('*' is only allowed at the end of a path)")
	case wcAdjacentNonSlashRegEx(path):
		return false, wildcardError(path, "('+' is not allowed next to a non-slash)")
	}
	return true, nil
}

// ParseUnauthenticatedPaths converts a list of special paths to a
// loginPathsEntry
func ParseUnauthenticatedPaths(paths []string) (*loginPathsEntry, error) {
	var tempPaths []string
	tempWildcardPaths := make([]wildcardPath, 0)
	for _, path := range paths {
		if ok, err := isValidUnauthenticatedPath(path); !ok {
			return nil, err
		}

		if strings.Contains(path, "+") {
			// Paths with wildcards are not stored in the radix tree because
			// the radix tree does not handle wildcards in the middle of strings.
			isPrefix := false
			if path[len(path)-1] == '*' {
				isPrefix = true
				path = path[0 : len(path)-1]
			}
			// We are micro-optimizing by storing pre-split slices of path segments
			wcPath := wildcardPath{segments: strings.Split(path, "/"), isPrefix: isPrefix}
			tempWildcardPaths = append(tempWildcardPaths, wcPath)
		} else {
			// accumulate paths that do not contain wildcards
			// to be stored in the radix tree
			tempPaths = append(tempPaths, path)
		}
	}

	return &loginPathsEntry{
		paths:         PathsToRadix(tempPaths),
		wildcardPaths: tempWildcardPaths,
	}, nil
}

// PathsToRadix converts a list of special paths to a radix tree.
func PathsToRadix(paths []string) *radix.Tree {
	tree := radix.New()
	for _, path := range paths {
		// Check if this is a prefix or exact match
		prefixMatch := len(path) >= 1 && path[len(path)-1] == '*'
		if prefixMatch {
			path = path[:len(path)-1]
		}

		tree.Insert(path, prefixMatch)
	}

	return tree
}

// filteredHeaders returns a headers map[string][]string that
// contains the filtered values contained in candidateHeaders. Filtering of
// candidateHeaders from the origHeaders is done is a case-insensitive manner.
// Headers that match values from deniedHeaders will be ignored.
func filteredHeaders(origHeaders map[string][]string, candidateHeaders, deniedHeaders []string) map[string][]string {
	// Short-circuit if there's nothing to filter
	if len(candidateHeaders) == 0 {
		return nil
	}

	retHeaders := make(map[string][]string, len(origHeaders))

	// Filter candidateHeaders values through deniedHeaders first. Returns the
	// lowercased complement set. We call even if no denied headers to get the
	// values lowercased.
	allowedCandidateHeaders := strutil.Difference(candidateHeaders, deniedHeaders, true)

	// Create a map that uses lowercased header values as the key and the original
	// header naming as the value for comparison down below.
	lowerOrigHeaderKeys := make(map[string]string, len(origHeaders))
	for key := range origHeaders {
		lowerOrigHeaderKeys[strings.ToLower(key)] = key
	}

	// Case-insensitive compare of passthrough headers against originating
	// headers. The returned headers will be the same casing as the originating
	// header name.
	for _, ch := range allowedCandidateHeaders {
		if header, ok := lowerOrigHeaderKeys[ch]; ok {
			retHeaders[header] = origHeaders[header]
		}
	}

	return retHeaders
}

// Invalidate is used to route a cache invalidation request to the correct plugin
func (r *Router) Invalidate(ctx context.Context, key string) bool {
	re, ok := r.matchingRouteEntryByPath(ctx, key, false)
	if ok && strings.HasPrefix(key, re.StoragePrefix) {
		re.RLock()
		defer re.RUnlock()
		re.Backend.InvalidateKey(ctx, strings.TrimPrefix(key, re.StoragePrefix))
		return true
	}
	return false
}

func (r *Router) Get(path string) (*RouteEntry, bool) {
	r.l.RLock()
	defer r.l.RUnlock()
	raw, ok := r.root.Get(path)
	if !ok {
		return nil, false
	}
	return raw.(*RouteEntry), true
}

func (r *Router) SetTokenStoreSaltFunc(fn func(context.Context) (*salt.Salt, error)) {
	r.tokenStoreSaltFunc = fn
}

// ResolvePath performs a ResolvePathOperation request against the specified
// mount to canonicalize the given path.
//
//   - mount, by construction in r.MatchingMount(...) is namespaced.
//   - path, by construction prior to this, contains the mount point but does not
//     contain the namespace path.
//   - data is any request data
//   - mount point and path both should not contain a leading '/'.
//
// We need to preserve this on the return i.e., the resulting path should
// contain the mount point but not the namespace path.
//
// Our results are:
//
//   - The cleaned and canonicalized request path
//   - The cleaned and canonicalized request data
//   - Any error which occurred
func (r *Router) ResolvePath(ctx context.Context, mount string, path string, data map[string]any, operation logical.Operation) (string, map[string]any, error) {
	matchingBackend := r.matchingBackend(mount)
	if matchingBackend == nil {
		// If the path does not exist, we'll wait later to err.
		return r.maybeCanonicalizeList(path, operation, data)
	}

	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return "", nil, err
	}

	// Invariant: we know nsPath and reqPath should be clean when
	// provided to us, so we should be able to join them explicitly
	// with `/`. We want to handle slashes gracefully.
	nsPath := ns.Path
	nsPath = strings.TrimPrefix(nsPath, "/")
	nsPath = strings.TrimSuffix(nsPath, "/")

	reqPath := path
	reqPath = strings.TrimPrefix(reqPath, "/")

	reqPath = nsPath + "/" + reqPath
	reqPath = strings.TrimPrefix(reqPath, "/")

	mountPath := mount
	mountPath = strings.TrimPrefix(mountPath, "/")
	mountPath = strings.TrimSuffix(mountPath, "/") + "/"

	reqPath = strings.TrimPrefix(reqPath, mountPath)

	var reqData map[string]any
	if data != nil {
		reqData = make(map[string]any, len(data))
		if err := mapstructure.Decode(data, &reqData); err != nil {
			return "", nil, fmt.Errorf("failed to re-decode request data: %w", err)
		}
	}

	resp, err := matchingBackend.HandleRequest(ctx, &logical.Request{
		MountPoint: mount,
		Path:       reqPath,
		Operation:  logical.ResolvePathOperation,
		Data:       reqData,
		Storage:    r.MatchingStorageByAPIPath(ctx, path),
	})
	if err != nil {
		// If this backend doesn't support this operation or know about this
		// path, it means that the path should be treated as-is for ACL
		// purposes.
		if errors.Is(err, logical.ErrUnsupportedOperation) || errors.Is(err, logical.ErrUnsupportedPath) {
			return r.maybeCanonicalizeList(path, operation, data)
		}

		return "", nil, err
	}

	if resp == nil || resp.Data == nil {
		return r.maybeCanonicalizeList(path, operation, data)
	}

	if resp.IsError() {
		return "", nil, resp.Error()
	}

	// When told to skip canonicalization, respond accordingly. This differs
	// from a missing handler as that still performs certain canonicalization
	// events.
	if resp.Data["skip"] != nil {
		return path, data, nil
	}

	respData := data
	if canonData, ok := resp.Data["data"]; ok {
		respData, ok = canonData.(map[string]any)
		if !ok {
			return "", nil, fmt.Errorf("unknown type for 'data' from resolve-path operation: %T", canonData)
		}
	}

	var respPath string
	if canonPath, ok := resp.Data["path"]; ok {
		respPath, ok = canonPath.(string)
		if !ok {
			return "", nil, fmt.Errorf("unknown type for 'path' from resolve-path operation: %T", canonPath)
		}
	} else {
		// No new path so canonicalize the original one.
		return r.maybeCanonicalizeList(path, operation, respData)
	}

	respPath = strings.TrimPrefix(respPath, "/")
	respPath = mountPath + respPath

	// Validate path response to ensure plugin does not try to canonicalize
	// out of its mount when relative paths are allowed. Otherwise,
	// maybeCanonicalizeList handles this for the safer condition when
	// relative paths are disallowed.
	if r.relativePaths {
		// Use path.Clean(...) to validate prefix but discard the
		// result. The plugin itself may not expose a path (canonPath above
		// being the empty string) and thus path.Clean will not preserve that
		// trailing slash.
		cleaned := logical.UnsafeClean(respPath)
		if !strings.HasPrefix(cleaned, mountPath) && cleaned+"/" != mountPath {
			// Escaping.
			return "", nil, errors.New("backend returned unsafe relative path on resolve-path operation")
		}
	}

	respPath = strings.TrimPrefix(respPath, nsPath)
	respPath = strings.TrimPrefix(respPath, "/")

	return r.maybeCanonicalizeList(respPath, operation, respData)
}

// handle canonicalizing a request path to ensure it either ends in a
// trailing slash (if it a list operation) or explicitly does not end in
// a trailing slash (if it is not a list operation).
func (r *Router) maybeCanonicalizeList(respPath string, operation logical.Operation, data map[string]any) (string, map[string]any, error) {
	if !r.relativePaths {
		var err error
		respPath, err = logical.SafeClean(respPath)
		if err != nil {
			return "", nil, fmt.Errorf("backend returned relative path on clean operation: %q: %w", respPath, err)
		}
	}

	trailingSlash := strings.HasSuffix(respPath, "/")
	isList := operation == logical.ListOperation || operation == logical.ScanOperation

	if trailingSlash && !isList {
		respPath = strings.TrimSuffix(respPath, "/")
	} else if !trailingSlash && isList {
		respPath += "/"
	}

	return respPath, data, nil
}
