package tun

import (
	"net/netip"
	"strings"
)

// On macOS a TUN made by sing-tun itself (not by a Network Extension) has no resolver in the
// system DNS configuration: the system keeps asking the network's own servers. A server on the
// local network is reached through its more specific LAN route and never enters the TUN, so
// DNS hijacking never sees those queries. These helpers write the TUN's DNS servers into the
// dynamic store the way a Network Extension does with NEDNSSettings and matchDomains [""]:
// a service DNS entry whose empty supplemental match domain makes it answer every domain.

// hDarwinDNSKey is the dynamic store key of the TUN's DNS entry.
func hDarwinDNSKey(interfaceName string) string {
	return "State:/Network/Service/sing-tun-" + interfaceName + "/DNS"
}

// hDarwinDNSScript is the scutil input that adds the DNS entry as a temporary key: configd
// removes it when the scutil session ends, also when the process that owns it dies.
func hDarwinDNSScript(key string, servers []netip.Addr) string {
	var script strings.Builder
	script.WriteString("open\n")
	script.WriteString("d.init\n")
	script.WriteString("d.add ServerAddresses *")
	for _, server := range servers {
		script.WriteString(" ")
		script.WriteString(server.String())
	}
	script.WriteString("\n")
	script.WriteString("d.add SupplementalMatchDomains * \"\"\n")
	script.WriteString("d.add SupplementalMatchDomainsNoSearch # 1\n")
	script.WriteString("add " + key + " temporary\n")
	return script.String()
}

// hDarwinDNSShown reports whether `scutil` output of `show <key>` holds the entry: the match
// domain, and every server as a whole array item (so 172.19.0.2 does not match 172.19.0.20).
func hDarwinDNSShown(output string, servers []netip.Addr) bool {
	if !strings.Contains(output, "ServerAddresses") || !strings.Contains(output, "SupplementalMatchDomains") {
		return false
	}
	shown := make(map[string]bool)
	for _, line := range strings.Split(output, "\n") {
		_, value, found := strings.Cut(line, " : ")
		if found {
			shown[strings.TrimSpace(value)] = true
		}
	}
	for _, server := range servers {
		if !shown[server.String()] {
			return false
		}
	}
	return true
}
