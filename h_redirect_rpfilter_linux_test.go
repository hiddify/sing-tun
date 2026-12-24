package tun

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sagernet/sing/common/logger"
)

func TestH_RPFilterRestored(t *testing.T) {
	old := hRPFilterDirectory
	hRPFilterDirectory = t.TempDir() + "/"
	defer func() { hRPFilterDirectory = old }()
	path := func(name string) string { return filepath.Join(hRPFilterDirectory, name, "rp_filter") }
	write := func(name, value string) {
		if err := os.MkdirAll(filepath.Dir(path(name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path(name), []byte(value+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	require := func(name, want string) {
		t.Helper()
		content, _ := os.ReadFile(path(name))
		if got := strings.TrimSpace(string(content)); got != want {
			t.Fatalf("%s is %q, want %q", name, got, want)
		}
	}
	zero := func() {
		for _, name := range []string{"all", "eth0", "eth1", "lo"} {
			write(name, "0")
		}
	}
	write("all", "1")
	write("eth0", "2")
	write("eth1", "1")
	write("lo", "0")
	first := &autoRedirect{tunOptions: &Options{}, logger: logger.NOP()}
	second := &autoRedirect{tunOptions: &Options{}, logger: logger.NOP()}
	first.hSaveRPFilter()
	zero()
	second.hSaveRPFilter()
	first.hRestoreRPFilter()
	require("all", "0") // the second still runs
	write("eth1", "2")  // someone else
	second.hRestoreRPFilter()
	require("all", "1")
	require("eth0", "2")
	require("eth1", "2")
	require("lo", "0")
	write("all", "0")
	second.hRestoreRPFilter() // a second close does nothing
	require("all", "0")
}
