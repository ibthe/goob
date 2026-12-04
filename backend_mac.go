//go:build darwin

package main

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------- macOS: byedpi (ciadpi) как локальный SOCKS5 + системный прокси ----------

type macBackend struct{}

var (
	frontMu sync.Mutex
	front   *frontServer

	activePortMu sync.RWMutex
	activePort   = macPort
)

// reserveLocalPort asks the kernel for an unused loopback port. The listener is
// released immediately before ciadpi binds it; Start retries if another process
// wins that small race.
func reserveLocalPort() (string, error) {
	ln, err := net.Listen("tcp", net.JoinHostPort(macHost, "0"))
	if err != nil {
		return "", err
	}
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	if err := ln.Close(); err != nil {
		return "", err
	}
	return port, nil
}

func setActivePort(port string) {
	activePortMu.Lock()
	activePort = port
	activePortMu.Unlock()
}

func getActivePort() string {
	activePortMu.RLock()
	defer activePortMu.RUnlock()
	return activePort
}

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
	// Дополнительные TCP-профили, составленные по результатам анализа
	// стратегии ByeByeDPI. Берём только опции, доступные в macOS-сборке
	// ciadpi; FAKE_SUPPORT- и Linux-only опции сюда не попадают.
	extra := [][]string{
		{"--disorder", "1", "--disorder", "3:5:3+s", "--tlsrec", "1+s"},
		{"--disoob", "2", "--split", "4", "--split", "3+s", "--tlsrec", "3+s"},
		{"--oob", "1", "--auto", "torst,redirect,ssl_err,conn", "--split", "1", "--split", "5+s", "--split", "10+s", "--split", "15+s", "--split", "20+s", "--tlsrec", "1+s"},
		{"--disorder", "1", "--disoob", "2", "--split", "5", "--oob", "1+s", "--disorder", "3+s", "--split", "6+s", "--disorder", "9+s"},
		{"--disorder", "1", "--split", "1+s", "--disorder", "3+s", "--split", "6+s", "--disorder", "9+s", "--split", "12+s", "--disorder", "15+s"},
		{"--split", "1+s", "--split", "3+s", "--split", "6+s", "--split", "9+s", "--split", "12+s", "--split", "15+s", "--split", "20+s"},
		{"--split", "4+s", "--tlsrec", "9+s"},
		{"--oob", "1", "--tlsrec", "1+s", "--split", "1+s", "--disorder", "3+s"},
		{"--oob", "2", "--disorder", "6+s", "--disoob", "5+hm"},
		{"--split", "5+s", "--split", "35+s", "--tlsminor", "3"},
		{"--oob", "1+s", "--disorder", "3+s"},
		{"--oob", "1", "--split", "4", "--split", "6"},
		{"--disoob", "1", "--tlsrec", "25+s"},
	}
	seen := make(map[string]bool, len(out)+len(extra))
	for _, st := range out {
		seen[strings.Join(st.Args, "\x00")] = true
	}
	for _, args := range extra {
		key := strings.Join(args, "\x00")
		if seen[key] {
			continue
		}
		seen[key] = true
		add(args...)
	}
	return out
}

// Не запускаем сразу много вариантов: один и тот же канал и одни и те же
// тестовые узлы иначе получают конкурирующие потоки и дают нестабильные
// таймауты. Два процесса сохраняют приемлемую скорость подбора.
func (macBackend) Parallel() int { return 2 }

func (macBackend) Start(s Strategy, slot int) (*exec.Cmd, *url.URL, error) {
	exe := filepath.Join(binDir(), "ciadpi")
	if _, err := os.Stat(exe); err != nil {
		return nil, nil, errors.New("не найден ciadpi внутри приложения: переустановите goob")
	}
	// Не привязываемся к фиксированным 1080–1083: эти порты могут быть
	// заняты старым ciadpi после аварийного завершения или другой программой.
	// Для каждого параллельного слота резервируем отдельный свободный порт.
	var lastErr error
	for attempt := 0; attempt < 12; attempt++ {
		port, err := reserveLocalPort()
		if err != nil {
			return nil, nil, fmt.Errorf("не удалось выбрать свободный локальный порт: %w", err)
		}
		args := append([]string{"-i", macHost, "-p", port}, s.Args...)
		cmd := exec.Command(exe, args...)
		if err := startChecked(cmd, "ciadpi"); err != nil {
			lastErr = err
			if strings.Contains(strings.ToLower(err.Error()), "address already in use") {
				continue
			}
			return nil, nil, err
		}
		if slot == 0 {
			// Финальный запуск тоже идёт через slot 0. Enable направит
			// локальный фронтенд именно на порт этого процесса.
			setActivePort(port)
		}
		addr := net.JoinHostPort(macHost, port)
		if !waitForListener(addr, 1500*time.Millisecond) {
			kill(cmd)
			return nil, nil, fmt.Errorf("ciadpi запустился, но не открыл SOCKS-порт %s", addr)
		}
		u, _ := url.Parse("socks5://" + addr)
		return cmd, u, nil
	}
	return nil, nil, fmt.Errorf("не удалось запустить ciadpi: все выбранные локальные порты заняты (последняя ошибка: %v)", lastErr)
}

// waitForListener confirms that the child actually bound its requested port.
// A live process alone is insufficient: ciadpi may still be starting or may
// have failed asynchronously while its parent remains alive.
func waitForListener(addr string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if portListening(addr) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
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
	// The snapshot is durable: if the app is force-quit or the Mac reboots,
	// the next launch can restore the settings that existed before goob.
	savedStateMu.Lock()
	if savedState == nil {
		previous, found, err := loadProxySnapshot()
		if err != nil {
			savedStateMu.Unlock()
			return fmt.Errorf("не удалось прочитать сохранённые настройки прокси: %w", err)
		}
		if found {
			savedState = previous
		} else {
			savedState = snapshotProxies()
			if len(savedState) == 0 {
				savedStateMu.Unlock()
				return errors.New("не найдено ни одного сетевого подключения")
			}
			if err := saveProxySnapshot(savedState); err != nil {
				savedState = nil
				savedStateMu.Unlock()
				return fmt.Errorf("не удалось сохранить прежние настройки прокси: %w", err)
			}
		}
	}
	st := savedState
	savedStateMu.Unlock()
	if len(st) == 0 {
		return errors.New("не найдено ни одного сетевого подключения")
	}

	frontMu.Lock()
	if front == nil {
		f, err := startFront(macHost+":"+macFront, net.JoinHostPort(macHost, getActivePort()))
		if err != nil {
			frontMu.Unlock()
			return fmt.Errorf("не удалось открыть %s:%s: %v", macHost, macFront, err)
		}
		front = f
	}
	frontMu.Unlock()

	return runNet(proxyCmds(st, true))
}

func (macBackend) Enable() error { return enableMacProxies() }

func (macBackend) Disable() error { return disableMacProxies() }

func disableMacProxies() error {
	savedStateMu.Lock()
	st := savedState
	savedStateMu.Unlock()
	if st == nil {
		previous, found, err := loadProxySnapshot()
		if err != nil {
			return fmt.Errorf("не удалось прочитать снимок системного прокси: %w", err)
		}
		if found {
			st = previous
		}
	}

	current := snapshotProxies()
	if len(current) == 0 {
		// If networksetup cannot enumerate services, do not stop ciadpi or
		// the front proxy: macOS may still be routing user traffic through it.
		return errors.New("не удалось проверить сетевые службы macOS для восстановления прокси")
	}

	var cmds [][]string
	if st != nil {
		cmds = proxyRestoreOwnedCmds(st, current)
	} else {
		// Legacy recovery: no snapshot exists, so only turn off settings
		// that still point at goob. Never clear another proxy's settings.
		cmds = proxyDisableOwnedCmds(current)
	}
	if err := runNet(cmds); err != nil {
		// Keep both the front proxy and the ciadpi process alive. If the user
		// cancels the administrator prompt, the active system proxy must not
		// become a dead localhost address. The snapshot is kept for retry.
		savedStateMu.Lock()
		savedState = st
		savedStateMu.Unlock()
		return fmt.Errorf("не удалось восстановить системные настройки прокси: %w", err)
	}

	// Only stop the local listener after system proxy settings have been
	// restored (or the user has manually redirected them elsewhere).
	frontMu.Lock()
	if front != nil {
		front.stop()
		front = nil
	}
	frontMu.Unlock()

	if st != nil {
		if err := removeProxySnapshot(); err != nil {
			savedStateMu.Lock()
			savedState = st
			savedStateMu.Unlock()
			return fmt.Errorf("прокси восстановлен, но не удалось удалить снимок настроек: %w", err)
		}
	}
	savedStateMu.Lock()
	savedState = nil
	savedStateMu.Unlock()
	return nil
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
	for _, service := range macServices() {
		state := proxyState{
			service: service,
			socks:   getProxy("socksfirewall", service),
			web:     getProxy("web", service),
			secure:  getProxy("secureweb", service),
		}
		for _, kind := range missingProxyKinds(state) {
			bad = append(bad, service+" ("+kind+")")
		}
	}
	if len(bad) > 0 {
		return errors.New("системный прокси goob включён не полностью: " + strings.Join(bad, ", "))
	}
	return nil
}

// Cleanup убирает хвосты аварийного завершения: наши процессы и прокси,
// указывающий на наш порт. Чужие процессы ciadpi не трогаем и пароль не
// спрашиваем - cleanup вызывается в том числе при выходе из программы.
func (macBackend) Cleanup() {
	killAll()
	frontMu.Lock()
	if front != nil {
		front.stop()
		front = nil
	}
	frontMu.Unlock()

	saved, found, loadErr := loadProxySnapshot()
	current := snapshotProxies()
	if len(current) == 0 {
		return
	}
	var cmds [][]string
	if loadErr == nil && found {
		cmds = proxyRestoreOwnedCmds(saved, current)
	} else {
		// No durable snapshot (old version or damaged file): recover safely
		// by disabling only the proxy endpoints that still point at goob.
		cmds = proxyDisableOwnedCmds(current)
	}
	ok := true
	for _, command := range cmds {
		if err := exec.Command(command[0], command[1:]...).Run(); err != nil {
			ok = false
		}
	}
	if ok && found && loadErr == nil {
		_ = removeProxySnapshot()
	}
}
