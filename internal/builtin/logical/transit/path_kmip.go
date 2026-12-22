package transit

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	uuid "github.com/hashicorp/go-uuid"
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/helper/keysutil"
	"github.com/openbao/openbao/sdk/v2/helper/locksutil"
	"github.com/openbao/openbao/sdk/v2/logical"
)

// KMIP managed-object API for Transit.
//
// These endpoints carry KMIP semantics (lifecycle state machine, attributes)
// in a JSON-friendly shape. The KMIP listener in internal/kmip translates
// TTLV operations into requests against these paths, so every KMIP
// operation goes through core's authentication, ACL and audit layers.
//
// Each KMIP operation has its own path so ACL policies can be written per
// operation, e.g. denying "kmip/object/+/material" (key export) while
// allowing "kmip/object/+/activate".

const operationPrefixTransitKmip = "transit-kmip"

type kmipLocateFilter struct {
	objectType string
	state      string
	algorithm  string
	length     int
	usageMask  int64
	names      []string
	groups     []string
	custom     map[string][]string
}

func kmipIdField() *framework.FieldSchema {
	return &framework.FieldSchema{
		Type:        framework.TypeString,
		Description: "Kmip unique identifier.",
	}
}

func kmipTemplateFields(register bool) map[string]*framework.FieldSchema {
	fields := map[string]*framework.FieldSchema{
		"object_type": {
			Type:        framework.TypeString,
			Default:     kmipObjectTypeSymmetricKey,
			Description: "KMIP object type. Only SymmetricKey is supported.",
		},
		"algorithm": {
			Type:        framework.TypeString,
			Default:     "AES",
			Description: "KMIP Cryptographic Algorithm. Only AES is supported.",
		},
		"length": {
			Type:        framework.TypeInt,
			Description: "KMIP Cryptographic Length in bits (128 or 256).",
		},
		"usage_mask": {
			Type:        framework.TypeInt64,
			Description: "KMIP Cryptographic Usage Mask bitmask.",
		},
		"names": {
			Type:        framework.TypeStringSlice,
			Description: "KMIP Name attribute values.",
		},
		"object_groups": {
			Type:        framework.TypeStringSlice,
			Description: "KMIP Object Group attribute values.",
		},
		"contact_information": {
			Type:        framework.TypeString,
			Description: "KMIP Contact Information attribute.",
		},
		"custom_attributes": {
			Type:        framework.TypeMap,
			Description: "Custom (x-) text attributes; map of attribute name to a list of values.",
		},
		"activation_date": {
			Type:        framework.TypeInt64,
			Description: "Activation Date as Unix seconds. If in the past or now, the object is created Active.",
		},
	}
	if register {
		fields["key_material"] = &framework.FieldSchema{
			Type:        framework.TypeString,
			Description: "Base64-encoded raw symmetric key material to register.",
		}
	}
	return fields
}

func (b *backend) pathKmipCreate() *framework.Path {
	return &framework.Path{
		Pattern: "kmip/create$",
		DisplayAttrs: &framework.DisplayAttributes{
			OperationPrefix: operationPrefixTransitKmip,
			OperationVerb:   "create",
			OperationSuffix: "object",
		},
		Fields: kmipTemplateFields(false),
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{Callback: b.pathKmipCreateWrite(false)},
		},
		HelpSynopsis: "Create a kmip managed key backed by a transit engine",
	}
}

func (b *backend) pathKmipRegister() *framework.Path {
	return &framework.Path{
		Pattern: "kmip/register$",
		DisplayAttrs: &framework.DisplayAttributes{
			OperationPrefix: operationPrefixTransitKmip,
			OperationVerb:   "register",
			OperationSuffix: "object",
		},
		Fields: kmipTemplateFields(true),
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{Callback: b.pathKmipCreateWrite(true)},
		},
		HelpSynopsis: "Register client-supplied symmetric key material as kmip object",
	}
}

func (b *backend) pathKmipLocate() *framework.Path {
	return &framework.Path{
		Pattern: "kmip/locate$",
		DisplayAttrs: &framework.DisplayAttributes{
			OperationPrefix: operationPrefixTransitKmip,
			OperationVerb:   "locate",
			OperationSuffix: "objects",
		},
		Fields: map[string]*framework.FieldSchema{
			"object_type":       {Type: framework.TypeString, Description: "Match KMIP object type."},
			"state":             {Type: framework.TypeString, Description: "Match KMIP lifecycle state."},
			"algorithm":         {Type: framework.TypeString, Description: "Match cryptographic algorithm."},
			"length":            {Type: framework.TypeInt, Description: "Match cryptographic length."},
			"usage_mask":        {Type: framework.TypeInt64, Description: "Objects must have all these usage bits."},
			"names":             {Type: framework.TypeStringSlice, Description: "Objects must carry every listed Name."},
			"object_groups":     {Type: framework.TypeStringSlice, Description: "Objects must belong to every listed group."},
			"custom_attributes": {Type: framework.TypeMap, Description: "Objects must carry these custom attribute values."},
			"max_items":         {Type: framework.TypeInt, Description: "Maximum number of identifiers to return (0 = unlimited)."},
			"offset_items":      {Type: framework.TypeInt, Description: "Number of matching identifiers to skip."},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{Callback: b.pathKmipLocateWrite},
		},
		HelpSynopsis: "Locate kmip objects matching given attributes.",
	}
}

func (b *backend) pathKmipObjectList() *framework.Path {
	return &framework.Path{
		Pattern: "kmip/object/?$",
		DisplayAttrs: &framework.DisplayAttributes{
			OperationPrefix: operationPrefixTransitKmip,
			OperationSuffix: "objects",
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ListOperation: &framework.PathOperation{Callback: b.pathKmipObjectListRead},
		},
		HelpSynopsis: "List kmip object identifiers",
	}
}

func (b *backend) pathKmipObject() *framework.Path {
	return &framework.Path{
		Pattern: "kmip/object/" + framework.GenericNameRegex("id") + "$",
		DisplayAttrs: &framework.DisplayAttributes{
			OperationPrefix: operationPrefixTransitKmip,
			OperationSuffix: "object",
		},
		Fields: map[string]*framework.FieldSchema{"id": kmipIdField()},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation:   &framework.PathOperation{Callback: b.pathKmipObjectRead},
			logical.DeleteOperation: &framework.PathOperation{Callback: b.pathKmipObjectDestory},
		},
		HelpSynopsis: "Read the attributes of, or destory, a kmip object.",
	}
}

func (b *backend) pathKmipObjectMaterial() *framework.Path {
	return &framework.Path{
		Pattern: "kmip/object/" + framework.GenericNameRegex("id") + "/material$",
		DisplayAttrs: &framework.DisplayAttributes{
			OperationPrefix: operationPrefixTransitKmip,
			OperationSuffix: "object-material",
		},
		Fields: map[string]*framework.FieldSchema{
			"id":      kmipIdField(),
			"message": {Type: framework.TypeString, Description: "Kmip Revocation Message."},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{Callback: b.pathKmipObjectMaterialRead},
		},
		HelpSynopsis: "Read the key material of a kmip object.",
	}
}

func (b *backend) pathKmipObjectActivate() *framework.Path {
	return &framework.Path{
		Pattern: "kmip/object/" + framework.GenericNameRegex("id") + "/activate$",
		DisplayAttrs: &framework.DisplayAttributes{
			OperationPrefix: operationPrefixTransitKmip,
			OperationVerb:   "activate",
			OperationSuffix: "object",
		},
		Fields: map[string]*framework.FieldSchema{"id": kmipIdField()},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{Callback: b.pathKmipObjectActivateWrite},
		},
		HelpSynopsis: "Move PreActive kmip object to Active State.",
	}
}

func (b *backend) pathKmipObjectRevoke() *framework.Path {
	return &framework.Path{
		Pattern: "kmip/object/" + framework.GenericNameRegex("id") + "/revoke$",
		DisplayAttrs: &framework.DisplayAttributes{
			OperationPrefix: operationPrefixTransitKmip,
			OperationVerb:   "revoke",
			OperationSuffix: "object",
		},
		Fields: map[string]*framework.FieldSchema{
			"id":                         kmipIdField(),
			"reason_code":                {Type: framework.TypeInt, Description: "KMIP Revocation Reason Code."},
			"message":                    {Type: framework.TypeString, Description: "KMIP Revocation Message."},
			"compromise_occurrence_date": {Type: framework.TypeInt64, Description: "Compromise Occurrence Date as Unix seconds."},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{Callback: b.pathKmipObjectRevokeWrite},
		},
		HelpSynopsis: "Revoke a kmip object(Deactivated | Compromised).",
	}
}

func (b *backend) pathKmipObjectAttribute() *framework.Path {
	return &framework.Path{
		Pattern: "kmip/object/" + framework.GenericNameRegex("id") + "/attribute$",
		DisplayAttrs: &framework.DisplayAttributes{
			OperationPrefix: operationPrefixTransitKmip,
			OperationSuffix: "object-attribute",
		},
		Fields: map[string]*framework.FieldSchema{
			"id":     kmipIdField(),
			"action": {Type: framework.TypeString, Description: "add | modify | delete."},
			"name":   {Type: framework.TypeString, Description: "Kmip attribute name."},
			"value":  {Type: framework.TypeString, Description: "Attribute value(text attributes only)."},
			"index":  {Type: framework.TypeInt, Default: 0, Description: "Attribute index for modify and delete."},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{Callback: b.pathKmipObjectAttributeWrite},
		},
		HelpSynopsis: "Add, modify or delete a client-modifiable Kmip attribute.",
	}
}

func (b *backend) pathKmipCreateWrite(register bool) framework.OperationFunc {
	return func(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
		if ot := d.Get("object_type").(string); ot != kmipObjectTypeSymmetricKey {
			return nil, logical.CodedError(http.StatusNotImplemented, "unsupported object type %q: only %s is supported", ot, kmipObjectTypeSymmetricKey)
		}

		algorithm := d.Get("algorithm").(string)
		length := d.Get("length").(int)

		var material []byte
		if register {
			var err error
			material, err = base64.StdEncoding.DecodeString(d.Get("key_material").(string))
			if err != nil || len(material) == 0 {
				return nil, logical.CodedError(http.StatusBadRequest, "key_material must be non-empty base64")
			}
			switch {
			case length == 0:
				length = len(material) * 8
			case length != len(material)*8:
				return nil, logical.CodedError(http.StatusBadRequest, "cryptographic length %d does not match key material of %d bits", length, len(material)*8)
			}
		}

		keyType, err := kmipKeyType(algorithm, length)
		if err != nil {
			return nil, err
		}

		custom, err := parseKmipCustomAttributes(d.Get("custom_attributes").(map[string]any))
		if err != nil {
			return nil, err
		}

		id, err := uuid.GenerateUUID()
		if err != nil {
			return nil, err
		}

		now := time.Now()
		obj := &kmipObject{
			ID:                 id,
			ObjectType:         kmipObjectTypeSymmetricKey,
			Origin:             "created",
			KeyName:            id,
			KeyVersion:         1,
			Algorithm:          "AES",
			Length:             length,
			UsageMask:          d.Get("usage_mask").(int64),
			State:              kmipStatePreActive,
			Names:              d.Get("names").([]string),
			ObjectGroups:       d.Get("object_groups").([]string),
			ContactInformation: d.Get("contact_information").(string),
			CustomAttributes:   custom,
			InitialDate:        now.Unix(),
			ActivationDate:     d.Get("activation_date").(int64),
		}
		if register {
			obj.Origin = "registered"
		}
		obj.updateLastChangeDate(now)

		lock := b.kmipLock(id)
		lock.Lock()
		defer lock.Unlock()

		txRollback, err := logical.StartTxStorage(ctx, req)
		if err != nil {
			return nil, err
		}
		defer txRollback()

		if err := b.createKmipBackingKey(ctx, req.Storage, id, keyType, material); err != nil {
			return nil, err
		}
		if err := b.storeKmipObject(ctx, req.Storage, obj); err != nil {
			return nil, err
		}
		if err := logical.EndTxStorage(ctx, req); err != nil {
			return nil, err
		}

		return &logical.Response{Data: obj.toKmipResponseData()}, nil
	}
}

func (b *backend) createKmipBackingKey(ctx context.Context, s logical.Storage, name string, keytype keysutil.KeyType, material []byte) error {
	policyRequest := keysutil.PolicyRequest{
		Storage:    s,
		Name:       name,
		KeyType:    keytype,
		Exportable: true,
		Upsert:     material == nil,
	}

	if material != nil {
		if err := b.lm.ImportPolicy(ctx, policyRequest, material, b.GetRandomReader()); err != nil {
			return logical.CodedError(http.StatusBadRequest, "failed to register key material: %s", err)
		}
	}

	p, _, err := b.GetPolicyExclusive(ctx, policyRequest, b.GetRandomReader())
	if err != nil {
		return err
	}

	if p == nil {
		return errors.New("transit key was not created")
	}
	defer p.Unlock()

	if p.LatestVersion != 1 {
		return fmt.Errorf("transit key %q already exists", name)
	}

	p.DeletionAllowed = true
	return p.Persist(ctx, s)
}

func (b *backend) pathKmipObjectRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	obj, err := b.loadKmipObject(ctx, req.Storage, d.Get("id").(string))
	if err != nil {
		return nil, err
	}
	return &logical.Response{Data: obj.toKmipResponseData()}, nil
}

func (b *backend) pathKmipObjectMaterialRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	obj, err := b.loadKmipObject(ctx, req.Storage, d.Get("id").(string))
	if err != nil {
		return nil, err
	}
	if obj.isDestroyed() {
		return nil, logical.CodedError(http.StatusNotFound, "key material of KMIP object %q has been destroyed", obj.ID)
	}

	p, _, err := b.GetPolicy(ctx, keysutil.PolicyRequest{Storage: req.Storage, Name: obj.KeyName}, b.GetRandomReader())
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, logical.CodedError(http.StatusNotFound, "backing transit key %q of KMIP object %q not found", obj.KeyName, obj.ID)
	}
	defer p.Unlock()

	if !p.Exportable {
		return nil, logical.CodedError(http.StatusForbidden, "backing transit key %q is not exportable", obj.KeyName)
	}
	entry, ok := p.Keys[strconv.Itoa(obj.KeyVersion)]
	if !ok || len(entry.Key) == 0 {
		return nil, logical.CodedError(http.StatusNotFound, "version %d of backing transit key %q not found", obj.KeyVersion, obj.KeyName)
	}

	data := obj.toKmipResponseData()
	data["key_material"] = base64.StdEncoding.EncodeToString(entry.Key)
	return &logical.Response{Data: data}, nil
}

func (b *backend) pathKmipObjectListRead(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	ids, err := b.listKmipObjectIds(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	return logical.ListResponse(ids), nil
}

func (b *backend) pathKmipObjectActivateWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	return b.mutateKmipObject(ctx, req, d.Get("id").(string), func(obj *kmipObject, now time.Time) (map[string]any, error) {
		if obj.State != kmipStatePreActive {
			return nil, wrongState(obj, "activate")
		}
		obj.State = kmipStateActive
		obj.ActivationDate = now.Unix()
		return nil, nil
	})
}

func (b *backend) pathKmipObjectRevokeWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	code := d.Get("reason_code").(int)
	if code <= 0 {
		return nil, logical.CodedError(http.StatusBadRequest, "reason_code is required")
	}
	return b.mutateKmipObject(ctx, req, d.Get("id").(string), func(obj *kmipObject, now time.Time) (map[string]any, error) {
		compromise := code == kmipRevocationKeyCompromise || code == kmipRevocationCACompromise
		switch {
		case compromise:
			switch obj.State {
			case kmipStatePreActive, kmipStateActive, kmipStateDeactivated:
				obj.State = kmipStateCompromised
			case kmipStateDestroyed:
				obj.State = kmipStateDestroyedCompromised
			default:
				return nil, wrongState(obj, "revoke (compromise)")
			}
			obj.CompromiseDate = now.Unix()
			obj.CompromiseOccurrenceDate = d.Get("compromise_occurrence_date").(int64)
			if obj.CompromiseOccurrenceDate == 0 {
				obj.CompromiseOccurrenceDate = now.Unix()
			}
		default:
			if obj.State != kmipStateActive {
				return nil, wrongState(obj, "revoke")
			}
			obj.State = kmipStateDeactivated
			obj.DeactivationDate = now.Unix()
		}
		obj.RevocationMessage = d.Get("message").(string)
		return nil, nil
	})
}

func (b *backend) pathKmipObjectDestory(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	return b.mutateKmipObject(ctx, req, d.Get("id").(string), func(obj *kmipObject, now time.Time) (map[string]any, error) {
		// KMIP 1.4 section 4.21: only non-Active objects may be destroyed.
		switch obj.State {
		case kmipStatePreActive, kmipStateDeactivated:
			obj.State = kmipStateDestroyed
		case kmipStateCompromised:
			obj.State = kmipStateDestroyedCompromised
		default:
			return nil, wrongState(obj, "destroy")
		}

		if err := b.lm.DeletePolicy(ctx, req.Storage, obj.KeyName); err != nil && !strings.Contains(err.Error(), "not found") {
			return nil, fmt.Errorf("failed to delete backing transit key: %w", err)
		}
		obj.DestroyDate = now.Unix()
		return nil, nil
	})
}

func (b *backend) pathKmipObjectAttributeWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	action := d.Get("action").(string)
	name := d.Get("name").(string)
	value := d.Get("value").(string)
	index := d.Get("index").(int)

	if action != "add" && action != "modify" && action != "delete" {
		return nil, logical.CodedError(http.StatusBadRequest, "action must be one of add, modify or delete")
	}
	if action != "delete" && value == "" {
		return nil, logical.CodedError(http.StatusBadRequest, "value is required")
	}

	return b.mutateKmipObject(ctx, req, d.Get("id").(string), func(obj *kmipObject, _ time.Time) (map[string]any, error) {
		if name == kmipAttrContactInformation {
			return applySingleAttribute(&obj.ContactInformation, action, value)
		}

		var values *[]string
		switch {
		case name == kmipAttrName:
			values = &obj.Names
		case name == kmipAttrObjectGroup:
			values = &obj.ObjectGroups
		case strings.HasPrefix(name, "x-"):
			if obj.CustomAttributes == nil {
				obj.CustomAttributes = map[string][]string{}
			}
			v := obj.CustomAttributes[name]
			values = &v
			defer func() {
				if len(v) == 0 {
					delete(obj.CustomAttributes, name)
				} else {
					obj.CustomAttributes[name] = v
				}
			}()
		default:
			return nil, logical.CodedError(http.StatusBadRequest, "attribute %q is server-managed or unsupported and cannot be changed by clients", name)
		}
		return applyMultiAttribute(values, action, value, index)
	})
}

func (b *backend) mutateKmipObject(ctx context.Context, req *logical.Request, id string, fn func(obj *kmipObject, now time.Time) (map[string]any, error)) (*logical.Response, error) {
	lock := b.kmipLock(id)
	lock.Lock()
	defer lock.Unlock()

	txRollback, err := logical.StartTxStorage(ctx, req)
	if err != nil {
		return nil, err
	}
	defer txRollback()

	obj, err := b.loadKmipObject(ctx, req.Storage, id)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	extra, err := fn(obj, now)
	if err != nil {
		return nil, err
	}
	obj.updateLastChangeDate(now)

	if err := b.storeKmipObject(ctx, req.Storage, obj); err != nil {
		return nil, err
	}
	if err := logical.EndTxStorage(ctx, req); err != nil {
		return nil, err
	}
	data := obj.toKmipResponseData()
	for k, v := range extra {
		data[k] = v
	}
	return &logical.Response{Data: data}, nil
}

func (b *backend) pathKmipLocateWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	custom, err := parseKmipCustomAttributes(d.Get("custom_attributes").(map[string]any))
	if err != nil {
		return nil, err
	}
	filter := kmipLocateFilter{
		objectType: d.Get("object_type").(string),
		state:      d.Get("state").(string),
		algorithm:  d.Get("algorithm").(string),
		length:     d.Get("length").(int),
		usageMask:  d.Get("usage_mask").(int64),
		names:      d.Get("names").([]string),
		groups:     d.Get("object_groups").([]string),
		custom:     custom,
	}

	ids, err := b.listKmipObjectIds(ctx, req.Storage)
	if err != nil {
		return nil, err
	}

	var matches []*kmipObject
	for _, id := range ids {
		obj, err := b.loadKmipObject(ctx, req.Storage, id)
		if err != nil {
			return nil, err
		}
		if filter.matches(obj) {
			matches = append(matches, obj)
		}
	}

	// Most recently created first, which is what most KMIP clients expect
	// when they Locate by Name and take the first result.
	slices.SortFunc(matches, func(a, b *kmipObject) int {
		if a.InitialDate != b.InitialDate {
			return int(b.InitialDate - a.InitialDate)
		}
		return strings.Compare(a.ID, b.ID)
	})

	total := len(matches)
	offset := max(d.Get("offset_items").(int), 0)
	if offset > total {
		offset = total
	}
	matches = matches[offset:]
	if maxItems := d.Get("max_items").(int); maxItems > 0 && maxItems < len(matches) {
		matches = matches[:maxItems]
	}

	result := make([]string, 0, len(matches))
	for _, obj := range matches {
		result = append(result, obj.ID)
	}
	return &logical.Response{Data: map[string]any{
		"ids":           result,
		"located_items": total,
	}}, nil
}

func (b *backend) kmipLock(id string) *locksutil.LockEntry {
	return locksutil.LockForKey(b.kmipLocks, id)
}

func (f kmipLocateFilter) matches(obj *kmipObject) bool {
	switch {
	case f.objectType != "" && f.objectType != obj.ObjectType,
		f.state != "" && f.state != obj.State,
		f.algorithm != "" && !strings.EqualFold(f.algorithm, obj.Algorithm),
		f.length != 0 && f.length != obj.Length,
		f.usageMask != 0 && obj.UsageMask&f.usageMask != f.usageMask:
		return false
	}
	for _, n := range f.names {
		if !slices.Contains(obj.Names, n) {
			return false
		}
	}
	for _, g := range f.groups {
		if !slices.Contains(obj.ObjectGroups, g) {
			return false
		}
	}
	for name, values := range f.custom {
		for _, v := range values {
			if !slices.Contains(obj.CustomAttributes[name], v) {
				return false
			}
		}
	}
	return true
}

func wrongState(obj *kmipObject, op string) error {
	return logical.CodedError(http.StatusConflict, "cannot %s KMIP object %q in state %s", op, obj.ID, obj.State)
}

func applySingleAttribute(field *string, action, value string) (map[string]any, error) {
	switch action {
	case "add":
		if *field != "" {
			return nil, logical.CodedError(http.StatusConflict, "single-instance attribute is already set")
		}
		*field = value
	case "modify":
		if *field == "" {
			return nil, logical.CodedError(http.StatusNotFound, "attribute is not set")
		}
		*field = value
	case "delete":
		if *field == "" {
			return nil, logical.CodedError(http.StatusNotFound, "attribute is not set")
		}
		value = *field
		*field = ""
	}
	return map[string]any{"attribute_index": 0, "attribute_value": value}, nil
}

func applyMultiAttribute(values *[]string, action, value string, index int) (map[string]any, error) {
	switch action {
	case "add":
		*values = append(*values, value)
		index = len(*values) - 1
	case "modify":
		if index < 0 || index >= len(*values) {
			return nil, logical.CodedError(http.StatusNotFound, "attribute index %d not found", index)
		}
		(*values)[index] = value
	case "delete":
		if index < 0 || index >= len(*values) {
			return nil, logical.CodedError(http.StatusNotFound, "attribute index %d not found", index)
		}
		value = (*values)[index]
		*values = slices.Delete(*values, index, index+1)
	}
	return map[string]any{"attribute_index": index, "attribute_value": value}, nil
}

func parseKmipCustomAttributes(raw map[string]any) (map[string][]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}

	out := make(map[string][]string, len(raw))
	for key, value := range raw {
		if !strings.HasPrefix(key, "x-") {
			return nil, logical.CodedError(http.StatusBadRequest, "custom attributes %q must start with \"x-\"", key)
		}
		switch v := value.(type) {
		case string:
			out[key] = []string{v}
		case []string:
			out[key] = slices.Clone(v)
		case []any:
			for _, e := range v {
				s, ok := e.(string)
				if !ok {
					return nil, logical.CodedError(http.StatusNotImplemented, "custom attribute %q: only text values are supported", key)
				}
				out[key] = append(out[key], s)
			}
		default:
			return nil, logical.CodedError(http.StatusNotImplemented, "custom attribute %q: only text values are supported", key)
		}
	}
	return out, nil
}
