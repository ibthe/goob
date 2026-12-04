package main

import (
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
