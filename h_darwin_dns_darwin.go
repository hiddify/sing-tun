package tun

import (
	"io"
	"net/netip"
	"os/exec"
	"strings"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

// hDarwinSystemDNS is a running scutil session that holds the TUN's temporary DNS entry.
type hDarwinSystemDNS struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
	done  chan struct{}
}

// hSetSystemDNS points the system resolver at the TUN's DNS servers, as tun_windows.go does
// with SetDNS and a Network Extension with NEDNSSettings, when the TUN routes the traffic and
// its DNS mode is not disabled.
func (t *NativeTun) hSetSystemDNS() error {
	if t.options.FileDescriptor != 0 || !t.options.AutoRoute || t.options.DNSModeOrDefault() == DNSModeDisabled {
		return nil
	}
	servers, err := t.options.DNSServerAddress()
	if err != nil {
		return err
	}
	if len(servers) == 0 {
		return nil
	}
	key := hDarwinDNSKey(t.options.Name)
	cmd := exec.Command("scutil")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return E.Cause(err, "set system dns")
	}
	err = cmd.Start()
	if err != nil {
		return E.Cause(err, "set system dns: start scutil")
	}
	session := &hDarwinSystemDNS{cmd: cmd, stdin: stdin, done: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		close(session.done)
	}()
	// stdin stays open: the temporary key lives as long as this session.
	_, err = io.WriteString(stdin, hDarwinDNSScript(key, servers))
	if err == nil {
		err = hWaitDarwinDNS(key, servers, session.done)
	}
	if err != nil {
		session.close()
		return E.Cause(err, "set system dns")
	}
	t.systemDNS = session
	flushDNSCache()
	return nil
}

// hWaitDarwinDNS waits until the store shows the entry, so a failure is reported, not ignored.
func hWaitDarwinDNS(key string, servers []netip.Addr, done <-chan struct{}) error {
	deadline := time.Now().Add(3 * time.Second)
	for {
		select {
		case <-done:
			return E.New("scutil exited")
		default:
		}
		show := exec.Command("scutil")
		show.Stdin = strings.NewReader("show " + key + "\n")
		output, err := show.Output()
		if err == nil && hDarwinDNSShown(string(output), servers) {
			return nil
		}
		if time.Now().After(deadline) {
			return E.New("dns entry ", key, " not in the dynamic store")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// hUnsetSystemDNS ends the scutil session; configd removes its temporary key with it.
func (t *NativeTun) hUnsetSystemDNS() error {
	session := t.systemDNS
	t.systemDNS = nil
	if session == nil {
		return nil
	}
	return session.close()
}

func (s *hDarwinSystemDNS) close() error {
	_ = s.stdin.Close()
	select {
	case <-s.done:
		return nil
	case <-time.After(3 * time.Second):
		_ = s.cmd.Process.Kill()
		<-s.done
		return E.New("unset system dns: scutil did not exit")
	}
}
