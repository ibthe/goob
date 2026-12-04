package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// Логика системного прокси macOS вынесена отдельно от вызовов networksetup:
// её можно проверить тестами без macOS.

const (
	macPort  = "1080" // порт ciadpi
	macFront = "1079" // порт нашего SOCKS с DoH, его видят приложения
	macHost  = "127.0.0.1"
)

var proxyKinds = []string{"socksfirewall", "web", "secureweb"}

type proxyTuple struct {
	enabled bool
	server  string
	port    string
}

// proxyState - то, что было в настройках до включения goob.
type proxyState struct {
	service string
	socks   proxyTuple
	web     proxyTuple
	secure  proxyTuple
}

func parseProxy(out string) proxyTuple {
	var t proxyTuple
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), ": ")
		if !ok {
			continue
		}
		switch k {
		case "Enabled":
			t.enabled = strings.EqualFold(v, "Yes")
		case "Server":
			t.server = v
		case "Port":
			t.port = v
		}
	}
	return t
}

// pointsToUs понимает, что прокси выставлен именно goob.
func pointsToUs(t proxyTuple) bool {
	return t.enabled && t.server == macHost && (t.port == macFront || t.port == macPort)
}

// missingProxyKinds returns the system proxy types that are not currently
// routed through goob. Recheck and crash cleanup share this exact predicate.
func missingProxyKinds(s proxyState) []string {
	var missing []string
	if !pointsToUs(s.socks) {
		missing = append(missing, "SOCKS")
	}
	if !pointsToUs(s.web) {
		missing = append(missing, "HTTP")
	}
	if !pointsToUs(s.secure) {
		missing = append(missing, "HTTPS")
	}
	return missing
}

// persistedProxyTuple and persistedProxyState keep the pre-goob system proxy
// snapshot across an application crash. The file is private to the current user.
type persistedProxyTuple struct {
	Enabled bool   `json:"enabled"`
	Server  string `json:"server"`
	Port    string `json:"port"`
}

type persistedProxyState struct {
	Service string               `json:"service"`
	Socks   persistedProxyTuple  `json:"socks"`
	Web     persistedProxyTuple  `json:"web"`
	Secure  persistedProxyTuple  `json:"secure"`
}

func toPersistedTuple(t proxyTuple) persistedProxyTuple {
	return persistedProxyTuple{Enabled: t.enabled, Server: t.server, Port: t.port}
}

func fromPersistedTuple(t persistedProxyTuple) proxyTuple {
	return proxyTuple{enabled: t.Enabled, server: t.Server, port: t.Port}
}

func writeProxySnapshotFile(path string, states []proxyState) error {
	if path == "" {
		return errors.New("путь к снимку системного прокси не задан")
	}
	items := make([]persistedProxyState, 0, len(states))
	for _, s := range states {
		if strings.TrimSpace(s.service) == "" {
			return errors.New("в снимке системного прокси есть пустое имя подключения")
		}
		items = append(items, persistedProxyState{
			Service: s.service,
			Socks:   toPersistedTuple(s.socks),
			Web:     toPersistedTuple(s.web),
			Secure:  toPersistedTuple(s.secure),
		})
	}
	data, err := json.Marshal(items)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(data)
	if writeErr == nil {
		writeErr = f.Sync()
	}
	closeErr := f.Close()
	if writeErr == nil {
		writeErr = closeErr
	}
	if writeErr != nil {
		_ = os.Remove(tmp)
		return writeErr
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func readProxySnapshotFile(path string) ([]proxyState, bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var items []persistedProxyState
	if err := json.Unmarshal(data, &items); err != nil {
		return nil, false, err
	}
	if len(items) == 0 || len(items) > 64 {
		return nil, false, errors.New("некорректный снимок системного прокси")
	}
	states := make([]proxyState, 0, len(items))
	for _, item := range items {
		if strings.TrimSpace(item.Service) == "" || len(item.Service) > 256 {
			return nil, false, errors.New("некорректное имя подключения в снимке прокси")
		}
		states = append(states, proxyState{
			service: item.Service,
			socks:   fromPersistedTuple(item.Socks),
			web:     fromPersistedTuple(item.Web),
			secure:  fromPersistedTuple(item.Secure),
		})
	}
	return states, true, nil
}

func proxySnapshotPath() (string, error) {
	d, err := os.UserConfigDir()
	if err != nil || d == "" {
		return "", errors.New("не удалось определить папку настроек для снимка прокси")
	}
	return filepath.Join(d, "goob", "mac-proxy-state.json"), nil
}

func saveProxySnapshot(states []proxyState) error {
	path, err := proxySnapshotPath()
	if err != nil {
		return err
	}
	return writeProxySnapshotFile(path, states)
}

func loadProxySnapshot() ([]proxyState, bool, error) {
	path, err := proxySnapshotPath()
	if err != nil {
		return nil, false, err
	}
	return readProxySnapshotFile(path)
}

func removeProxySnapshot() error {
	path, err := proxySnapshotPath()
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// proxyRestoreOwnedCmds restores only proxy types that still point at goob.
// A setting changed manually while goob was running is left untouched.
func proxyRestoreOwnedCmds(saved, current []proxyState) [][]string {
	currentByService := make(map[string]proxyState, len(current))
	for _, s := range current {
		currentByService[s.service] = s
	}
	var cmds [][]string
	restore := func(kind, service string, previous proxyTuple) {
		toggle := "-set" + kind + "proxystate"
		if !previous.enabled {
			cmds = append(cmds, []string{"networksetup", toggle, service, "off"})
			return
		}
		cmds = append(cmds,
			[]string{"networksetup", "-set" + kind + "proxy", service, previous.server, previous.port},
			[]string{"networksetup", toggle, service, "on"})
	}
	for _, previous := range saved {
		now, ok := currentByService[previous.service]
		if !ok {
			continue
		}
		if pointsToUs(now.socks) {
			restore("socksfirewall", previous.service, previous.socks)
		}
		if pointsToUs(now.web) {
			restore("web", previous.service, previous.web)
		}
		if pointsToUs(now.secure) {
			restore("secureweb", previous.service, previous.secure)
		}
	}
	return cmds
}

func proxyDisableOwnedCmds(current []proxyState) [][]string {
	var cmds [][]string
	for _, state := range current {
		for _, item := range []struct {
			kind string
			proxy proxyTuple
		}{
			{"socksfirewall", state.socks},
			{"web", state.web},
			{"secureweb", state.secure},
		} {
			if pointsToUs(item.proxy) {
				cmds = append(cmds, []string{"networksetup", "-set" + item.kind + "proxystate", state.service, "off"})
			}
		}
	}
	return cmds
}

// proxyCmds собирает команды networksetup, которые включают goob как прокси
// (wantOn) или возвращают настройки к снимку (wantOn == false).
func proxyCmds(st []proxyState, wantOn bool) [][]string {
	var cmds [][]string
	set := func(kind, service string, t proxyTuple) {
		toggle := "-set" + kind + "proxystate"
		if !t.enabled {
			cmds = append(cmds, []string{"networksetup", toggle, service, "off"})
			return
		}
		addr := "-set" + kind + "proxy"
		cmds = append(cmds,
			[]string{"networksetup", addr, service, t.server, t.port},
			[]string{"networksetup", toggle, service, "on"})
	}
	for _, s := range st {
		// SOCKS: наш сервер при включении, прежний - при выключении.
		if wantOn {
			cmds = append(cmds,
				[]string{"networksetup", "-setsocksfirewallproxy", s.service, macHost, macFront},
				[]string{"networksetup", "-setsocksfirewallproxystate", s.service, "on"})
		} else {
			set("socksfirewall", s.service, s.socks)
		}
		// HTTP/HTTPS: большинство программ читают именно эти настройки,
		// поэтому на время работы они тоже идут через goob, а при выключении
		// возвращаются к прежним значениям.
		for _, k := range proxyKinds[1:] {
			prev := s.web
			if k == "secureweb" {
				prev = s.secure
			}
			if wantOn {
				cmds = append(cmds,
					[]string{"networksetup", "-set" + k + "proxy", s.service, macHost, macFront},
					[]string{"networksetup", "-set" + k + "proxystate", s.service, "on"})
			} else {
				set(k, s.service, prev)
			}
		}
	}
	return cmds
}
