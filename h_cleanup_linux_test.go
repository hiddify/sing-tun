package tun

import (
	"net/netip"
	"os"
	"runtime"
	"testing"

	"github.com/sagernet/netlink"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// A TUN killed with auto_redirect on leaves its policy rules, the fallback rule behind the main
// table among them. The cleanup removes all of them, also when nobody names the table (the marker
// of an older core does not), and leaves another program's rule alone.
func TestH_CleanupLeftoversRemovesEveryRule(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	// a network namespace of its own. The thread goes back: it may be the main one, which does not end with the
	// test, and /proc/net is that thread's for the whole process
	runtime.LockOSThread()
	namespace, err := os.Open("/proc/thread-self/ns/net")
	require.NoError(t, err)
	defer namespace.Close()
	err = unix.Unshare(unix.CLONE_NEWNET)
	if err != nil {
		runtime.UnlockOSThread()
		t.Skip("needs a network namespace: ", err)
	}
	defer func() {
		if unix.Setns(int(namespace.Fd()), unix.CLONE_NEWNET) == nil {
			runtime.UnlockOSThread()
		}
	}()
	other := netlink.NewRule()
	other.Family = unix.AF_INET
	other.Priority = DefaultIPRoute2AutoRedirectFallbackRuleIndex
	other.Table = 3000
	require.NoError(t, netlink.RuleAdd(other))
	before, err := netlink.RuleList(netlink.FAMILY_V4)
	require.NoError(t, err)
	for _, testCase := range []struct {
		name         string
		table, named int
	}{
		{"default table, not named", DefaultIPRoute2TableIndex, 0},
		{"custom table", 2100, 2100},
	} {
		killed := &Options{
			Name:                                  "tun0",
			Inet4Address:                          []netip.Prefix{netip.MustParsePrefix("172.19.0.1/28")},
			AutoRoute:                             true,
			AutoRedirectMarkMode:                  true,
			IPRoute2TableIndex:                    testCase.table,
			IPRoute2RuleIndex:                     DefaultIPRoute2RuleIndex,
			IPRoute2AutoRedirectFallbackRuleIndex: DefaultIPRoute2AutoRedirectFallbackRuleIndex,
		}
		require.NoError(t, addRules(killed.rules()))

		CleanupLeftovers(Options{AutoRedirectMarkMode: true, IPRoute2TableIndex: testCase.named}, "sing-box")

		after, err := netlink.RuleList(netlink.FAMILY_V4)
		require.NoError(t, err)
		require.Equal(t, before, after, testCase.name)
	}
}

// The same without root: the options the cleanup works with name the table that the fallback rule
// of a TUN with the default options looks up, and keep a table that is named.
func TestH_CleanupLeftoversNamesTheTable(t *testing.T) {
	options := leftoverOptions(Options{AutoRedirectMarkMode: true})
	options.Inet4Address = []netip.Prefix{netip.MustParsePrefix("172.19.0.1/28")}
	var found bool
	for _, rule := range options.rules() {
		if rule.Priority == DefaultIPRoute2AutoRedirectFallbackRuleIndex {
			found = true
			require.Equal(t, DefaultIPRoute2TableIndex, rule.Table)
		}
	}
	require.True(t, found, "no fallback rule")
	require.Equal(t, 2100, leftoverOptions(Options{IPRoute2TableIndex: 2100}).IPRoute2TableIndex)
}
