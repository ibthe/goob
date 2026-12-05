package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProxySnapshotFileRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "proxy-state.json")
	want := []proxyState{{
		service: "Wi-Fi",
		socks:   proxyTuple{enabled: true, server: "127.0.0.1", port: "9050"},
		web:     proxyTuple{enabled: true, server: "proxy.example", port: "3128"},
		secure:  proxyTuple{enabled: false},
	}}
	if err := writeProxySnapshotFile(path, want); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("snapshot permissions = %o, want no group/other access", info.Mode().Perm())
	}
	got, found, err := readProxySnapshotFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !found || len(got) != 1 {
		t.Fatalf("read snapshot found=%v len=%d", found, len(got))
	}
	if got[0].service != want[0].service || got[0].socks != want[0].socks ||
		got[0].web != want[0].web || got[0].secure != want[0].secure {
		t.Fatalf("snapshot round trip = %+v, want %+v", got[0], want[0])
	}
}

func TestReadMissingProxySnapshot(t *testing.T) {
	got, found, err := readProxySnapshotFile(filepath.Join(t.TempDir(), "missing.json"))
	if err != nil || found || got != nil {
		t.Fatalf("missing snapshot = (%v, %v, %v), want (nil, false, nil)", got, found, err)
	}
}

func TestProxyRestoreOnlyTouchesSettingsOwnedByGoob(t *testing.T) {
	saved := []proxyState{{
		service: "Wi-Fi",
		socks:   proxyTuple{},
		web:     proxyTuple{enabled: true, server: "old.proxy", port: "3128"},
		secure:  proxyTuple{enabled: true, server: "secure.old.proxy", port: "4443"},
	}}
	current := []proxyState{{
		service: "Wi-Fi",
		socks:   proxyTuple{enabled: true, server: macHost, port: macFront},
		// The user changed HTTP while goob was running. Do not overwrite it.
		web:    proxyTuple{enabled: true, server: "new.proxy", port: "8080"},
		secure: proxyTuple{enabled: true, server: macHost, port: macFront},
	}}
	cmds := proxyRestoreOwnedCmds(saved, current)
	joined := make([]string, len(cmds))
	for i, cmd := range cmds {
		joined[i] = strings.Join(cmd, " ")
	}
	got := strings.Join(joined, "\n")
	for _, want := range []string{
		"networksetup -setsocksfirewallproxystate Wi-Fi off",
		"networksetup -setsecurewebproxy Wi-Fi secure.old.proxy 4443",
		"networksetup -setsecurewebproxystate Wi-Fi on",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("restore commands missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "new.proxy") || strings.Contains(got, "old.proxy") && strings.Contains(got, "setwebproxy") {
		t.Fatalf("manual HTTP proxy change must be preserved:\n%s", got)
	}
}

func TestProxyDisableOwnedOnly(t *testing.T) {
	current := []proxyState{{
		service: "Wi-Fi",
		socks:   proxyTuple{enabled: true, server: macHost, port: macFront},
		web:     proxyTuple{enabled: true, server: "corp.proxy", port: "3128"},
		secure:  proxyTuple{enabled: false},
	}}
	cmds := proxyDisableOwnedCmds(current)
	if len(cmds) != 1 || strings.Join(cmds[0], " ") != "networksetup -setsocksfirewallproxystate Wi-Fi off" {
		t.Fatalf("disable-owned commands = %v", cmds)
	}
}
