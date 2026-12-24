package tun

import (
	"os"
	"strings"
	"sync"

	E "github.com/sagernet/sing/common/exceptions"
)

// auto_redirect sets rp_filter to 0 for every interface, and nothing set it back: the machine's reverse
// path filter, a protection against spoofed packets, stayed off after a disconnect until the next
// reboot. The values are kept before they are overwritten and written back when the last auto_redirect
// of the network namespace closes. A value someone else changed meanwhile is left alone.

var hRPFilterDirectory = "/proc/sys/net/ipv4/conf/" // a variable for the tests

type hRPFilterNamespace struct {
	owners map[*autoRedirect]struct{}
	saved  map[string]string // path to value
}

var (
	hRPFilterAccess     sync.Mutex
	hRPFilterNamespaces = make(map[string]*hRPFilterNamespace)
)

// hSaveRPFilter runs in the redirect's network namespace, right before rp_filter is set to 0 there.
func (r *autoRedirect) hSaveRPFilter() {
	entries, err := os.ReadDir(hRPFilterDirectory)
	if err != nil {
		return
	}
	hRPFilterAccess.Lock()
	defer hRPFilterAccess.Unlock()
	namespace := hRPFilterNamespaces[r.tunOptions.NetNs]
	if namespace == nil {
		namespace = &hRPFilterNamespace{owners: make(map[*autoRedirect]struct{}), saved: make(map[string]string)}
		hRPFilterNamespaces[r.tunOptions.NetNs] = namespace
	}
	namespace.owners[r] = struct{}{}
	for _, entry := range entries {
		path := hRPFilterDirectory + entry.Name() + "/rp_filter"
		if _, loaded := namespace.saved[path]; loaded {
			continue
		}
		content, err := os.ReadFile(path)
		if value := strings.TrimSpace(string(content)); err == nil && value != "0" {
			namespace.saved[path] = value
		}
	}
}

// hRestoreRPFilter runs in the redirect's network namespace when it closes.
func (r *autoRedirect) hRestoreRPFilter() {
	hRPFilterAccess.Lock()
	defer hRPFilterAccess.Unlock()
	namespace := hRPFilterNamespaces[r.tunOptions.NetNs]
	if namespace == nil {
		return
	}
	if _, owned := namespace.owners[r]; !owned {
		return
	}
	delete(namespace.owners, r)
	if len(namespace.owners) > 0 {
		return
	}
	delete(hRPFilterNamespaces, r.tunOptions.NetNs)
	for path, value := range namespace.saved {
		content, err := os.ReadFile(path)
		if err != nil || strings.TrimSpace(string(content)) != "0" {
			continue // the interface is gone, or someone else set it
		}
		if err = os.WriteFile(path, []byte(value), 0o644); err != nil {
			r.logger.Warn(E.Cause(err, "write ", path))
		}
	}
}
