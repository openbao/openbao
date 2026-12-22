package command

import (
	"fmt"

	"github.com/openbao/openbao/v2/internal/helper/listenerutil"
	"github.com/openbao/openbao/v2/internal/kmip"
	"github.com/openbao/openbao/v2/internal/vault"
)

const listenerTypeKMIP = "kmip"

func partitionListeners(lns []listenerutil.Listener) (http, kmip []listenerutil.Listener) {
	for _, ln := range lns {
		if ln.Config != nil && ln.Config.Type == listenerTypeKMIP {
			kmip = append(kmip, ln)
		} else {
			http = append(http, ln)
		}
	}
	return http, kmip
}

// Todo: validate kmip listeners, return err if failed, handle same conditions as startHttpServer()
func startKmipServers(c *ServerCommand, core *vault.Core, lns []listenerutil.Listener) []*kmip.Server {
	servers := make([]*kmip.Server, 0, len(lns))
	for _, ln := range lns {
		cfg := kmip.Config{
			TransitMount: ln.Config.KMIPTransitMount,
			AuthMount:    ln.Config.KMIPAuthMount,
			AuthRole:     ln.Config.KMIPAuthRole,
			Namespace:    ln.Config.KMIPNamespace,
		}
		if ln.Config.MaxRequestSize > 0 {
			cfg.MaxMessageSize = int(ln.Config.MaxRequestSize)
		}
		srv := kmip.NewServer(core, ln, cfg, c.logger.Named(listenerTypeKMIP).With("address", ln.Listener.Addr().String()))
		go func(addr string) {
			if err := srv.Serve(); err != nil {
				c.UI.Error(fmt.Sprintf("KMIP server (listening on %s) exited with error: %v", addr, err))
			}
		}(ln.Listener.Addr().String())
		servers = append(servers, srv)
	}
	return servers
}
