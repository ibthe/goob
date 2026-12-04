//go:build darwin

package main

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// ---------- macOS: byedpi (ciadpi) как локальный SOCKS5 + системный прокси ----------

type macBackend struct{}

var (
	frontMu sync.Mutex
	front   *frontServer
)

func (macBackend) Name() string { return "byedpi (ciadpi)" }

func (macBackend) ProxyAddr() string { return macHost + ":" + macFront }

// На macOS byedpi не умеет fake/md5sig/ttl (эти режимы собираются только под Linux и Windows),
// поэтому перебираем комбинации split, oob, disoob, disorder и tlsrec.
func (macBackend) Strategies() []Strategy {
	var out []Strategy
	add := func(args ...string) {
		out = append(out, Strategy{Name: strings.Join(args, " "), Args: args})
	}
	pairs := [][]string{
		{"--oob", "1+s", "--split", "3+s"},
		{"--oob", "1", "--split", "2"},
		{"--split", "1", "--oob", "1"},
		{"--split", "1+s", "--disorder", "3+s"},
		{"--split", "1", "--disorder", "3+s"},
		{"--split", "1+s", "--disoob", "3+s"},
		{"--disoob", "1", "--split", "2"},
	}
	for _, tr := range [][]string{nil, {"--tlsrec", "3+s"}, {"--tlsrec", "1+s"}} {
		for _, p := range pairs {
			add(append(append([]string{}, p...), tr...)...)
		}
	}
	for _, m := range []string{"--oob", "--disoob", "--disorder", "--split"} {
		for _, pos := range []string{"1", "1+s", "3+s"} {
			for _, tr := range [][]string{nil, {"--tlsrec", "1+s"}} {
				add(append([]string{m, pos}, tr...)...)
			}
		}
	}
	add("--tlsrec", "1+s")
	add("--tlsrec", "3+s")
	return out
}

func (macBackend) Parallel() int { return 4 } // у каждого слота свой порт

func (macBackend) Start(s Strategy, slot int) (*exec.Cmd, *url.URL, error) {
	exe := filepath.Join(binDir(), "ciadpi")
	if _, err := os.Stat(exe); err != nil {
		return nil, nil, errors.New("не найден ciadpi внутри приложения: переустановите goob")
	}
	port := strconv.Itoa(1080 + slot)
	args := append([]string{"-i", macHost, "-p", port}, s.Args...)
	cmd := exec.Command(exe, args...)
	if err := startChecked(cmd, "ciadpi"); err != nil {
		return nil, nil, err
	}
	u, _ := url.Parse("socks5://" + macHost + ":" + port)
	return cmd, u, nil
}

func macServices() []string {
	out, _ := exec.Command("networksetup", "-listallnetworkservices").Output()
	var res []string
	for i, l := range strings.Split(string(out), "\n") {
		l = strings.TrimSpace(l)
		if i == 0 || l == "" || strings.HasPrefix(l, "*") {
			continue
		}
		res = append(res, l)
	}
	return res
}

// runNet выполняет команды networksetup. Если без пароля не вышло, один раз
// просит пароль администратора на весь пакет команд.
func runNet(cmds [][]string) error {
	if len(cmds) == 0 {
		return nil
	}
	failed := false
	for _, c := range cmds {
		if err := exec.Command(c[0], c[1:]...).Run(); err != nil {
			failed = true
			break
		}
	}
	if !failed {
		return nil
	}
	var parts []string
	for _, c := range cmds {
		q := make([]string, len(c))
		for i, a := range c {
			q[i] = shQuote(a)
		}
		parts = append(parts, strings.Join(q, " "))
	}
	script := strings.Join(parts, "; ")
	script = strings.ReplaceAll(script, `\`, `\\`)
	script = strings.ReplaceAll(script, `"`, `\"`)
	if err := exec.Command("osascript", "-e",
		`do shell script "`+script+`" with administrator privileges`).Run(); err != nil {
		return errors.New("не удалось изменить системный прокси (нужен пароль администратора)")
	}
	return nil
}

// ---------- состояние системного прокси ----------
//
// Перед включением запоминаем, что было в настройках, и возвращаем ровно это
// при выключении. Иначе выход из goob сносит чужой прокси, а отмена пароля
// оставляет прокси включённым на мёртвый порт.

// proxyKind = ("socksfirewall", "web", "secureweb") - часть флага networksetup.
func getProxy(kind, service string) proxyTuple {
	out, err := exec.Command("networksetup", "-get"+kind+"proxy", service).Output()
	if err != nil {
		return proxyTuple{}
	}
	return parseProxy(string(out))
}

func snapshotProxies() []proxyState {
	var st []proxyState
	for _, s := range macServices() {
		st = append(st, proxyState{
			service: s,
			socks:   getProxy("socksfirewall", s),
			web:     getProxy("web", s),
			secure:  getProxy("secureweb", s),
		})
	}
	return st
}

var (
	savedStateMu sync.Mutex
	savedState   []proxyState
)

func enableMacProxies() error {
	frontMu.Lock()
	if front == nil {
		f, err := startFront(macHost+":"+macFront, macHost+":"+macPort)
		if err != nil {
			frontMu.Unlock()
			return fmt.Errorf("не удалось открыть %s:%s: %v", macHost, macFront, err)
		}
		front = f
	}
	frontMu.Unlock()

	// Снимок делается один раз, до изменения настроек: повторные вызовы
	// Enable (например, после перезапуска движка) не затрут исходное
	// состояние и не «запомнят» собственный прокси goob.
	savedStateMu.Lock()
	if savedState == nil {
		savedState = snapshotProxies()
	}
	st := savedState
	savedStateMu.Unlock()
	if len(st) == 0 {
		return errors.New("не найдено ни одного сетевого подключения")
	}
	return runNet(proxyCmds(st, true))
}

func (macBackend) Enable() error { return enableMacProxies() }

func (macBackend) Disable() { disableMacProxies() }

func disableMacProxies() {
	frontMu.Lock()
	if front != nil {
		front.stop()
		front = nil
	}
	frontMu.Unlock()

	savedStateMu.Lock()
	st := savedState
	savedState = nil
	savedStateMu.Unlock()

	// Если снимка нет (первый запуск новой версии после старой), выключаем
	// только прокси, указывающий на наш порт, и не трогаем чужие настройки.
	if st == nil {
		var cmds [][]string
		for _, s := range macServices() {
			if pointsToUs(getProxy("socksfirewall", s)) {
				cmds = append(cmds, []string{"networksetup", "-setsocksfirewallproxystate", s, "off"})
			}
		}
		_ = runNet(cmds)
		return
	}
	_ = runNet(proxyCmds(st, false))
}

// Recheck проверяет, что приложения действительно ходят через goob, а не
// только то, что ciadpi жив. Это ловит случай «прокси не включён»/«пароль отменили».
func (macBackend) Recheck() error {
	frontMu.Lock()
	up := front != nil
	frontMu.Unlock()
	if !up {
		return errors.New("локальный прокси goob не запущен")
	}
	if !portListening(macHost + ":" + macFront) {
		return errors.New("локальный прокси goob не отвечает на " + macHost + ":" + macFront)
	}
	var bad []string
	for _, s := range macServices() {
		if !pointsToUs(getProxy("socksfirewall", s)) {
			bad = append(bad, s)
		}
	}
	if len(bad) > 0 {
		return errors.New("системный прокси не включён для: " + strings.Join(bad, ", "))
	}
	return nil
}

// Cleanup убирает хвосты аварийного завершения: наши процессы и прокси,
// указывающий на наш порт. Чужие процессы ciadpi не трогаем и пароль не
// спрашиваем - cleanup вызывается в том числе при выходе из программы.
func (macBackend) Cleanup() {
	killAll()
	for _, s := range macServices() {
		if pointsToUs(getProxy("socksfirewall", s)) {
			_ = exec.Command("networksetup", "-setsocksfirewallproxystate", s, "off").Run()
		}
	}
}
