package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Strategy struct {
	Name string
	Args []string // {bin} заменяется на папку с бинарниками
}

type backend interface {
	Strategies() []Strategy
	// Start запускает стратегию. slot нужен для параллельной проверки (отдельный порт).
	// Возвращает прокси для проверки (nil = прямое соединение).
	Start(s Strategy, slot int) (*exec.Cmd, *url.URL, error)
	Parallel() int // сколько стратегий можно проверять одновременно
	Enable() error
	Disable()
	Cleanup() // убрать хвосты после аварийного завершения прошлого запуска
}

func newBackend() backend {
	if runtime.GOOS == "windows" {
		return winBackend{}
	}
	return macBackend{}
}

// waiters: канал завершения для каждого запущенного процесса.
var waiters sync.Map // *exec.Cmd -> chan struct{}

func track(cmd *exec.Cmd) <-chan error {
	ch := make(chan error, 1)
	done := make(chan struct{})
	waiters.Store(cmd, done)
	go func() {
		err := cmd.Wait()
		close(done)
		ch <- err
	}()
	return ch
}

// startChecked запускает процесс и, если он завершился сразу (неверные аргументы,
// неподдерживаемая опция, нет прав), возвращает его вывод как ошибку.
func startChecked(cmd *exec.Cmd, who string) error {
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		return err
	}
	exited := track(cmd)
	select {
	case err := <-exited:
		msg := strings.TrimSpace(out.String())
		if msg == "" && err != nil {
			msg = err.Error()
		}
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return fmt.Errorf("%s завершился сразу: %s", who, msg)
	case <-time.After(400 * time.Millisecond):
		return nil
	}
}

func kill(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	cmd.Process.Kill()
	if v, ok := waiters.Load(cmd); ok {
		select {
		case <-v.(chan struct{}):
		case <-time.After(3 * time.Second):
		}
		waiters.Delete(cmd)
	}
}

func binDir() string {
	exe, _ := os.Executable()
	return filepath.Dir(exe)
}

func expand(args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = strings.ReplaceAll(a, "{bin}", binDir())
	}
	return out
}

func cachePath() string {
	d, _ := os.UserConfigDir()
	return filepath.Join(d, "goob", "cache.json")
}

func loadCache() string {
	data, err := os.ReadFile(cachePath())
	if err != nil {
		return ""
	}
	var m map[string]string
	json.Unmarshal(data, &m)
	return m["strategy"]
}

func saveCache(name string) {
	os.MkdirAll(filepath.Dir(cachePath()), 0o755)
	data, _ := json.Marshal(map[string]string{"strategy": name})
	os.WriteFile(cachePath(), data, 0o644)
}

// ---------- Windows: winws (zapret) через WinDivert ----------

type winBackend struct{}

// UDP: QUIC (YouTube и др.) и голос Discord/STUN. Применяется ко всем стратегиям.
var winUDP = []string{
	"--filter-udp=443", "--dpi-desync=fake", "--dpi-desync-repeats=6",
	"--dpi-desync-fake-quic={bin}/quic_initial_www_google_com.bin", "--new",
	"--filter-udp=50000-50100", "--filter-l7=discord,stun", "--dpi-desync=fake", "--dpi-desync-repeats=6", "--new",
}

func (winBackend) Strategies() []Strategy {
	const (
		tls    = "--dpi-desync-fake-tls={bin}/tls_clienthello_www_google_com.bin"
		tlsMod = "--dpi-desync-fake-tls-mod=rnd,dupsid,sni=www.google.com"
		pat    = "--dpi-desync-split-seqovl-pattern={bin}/tls_clienthello_www_google_com.bin"
	)
	t := func(name string, a ...string) Strategy {
		return Strategy{name, append([]string{"--filter-tcp=80,443"}, a...)}
	}
	return []Strategy{
		t("multidisorder+badseq", "--dpi-desync=fake,multidisorder", "--dpi-desync-split-pos=1,midsld", "--dpi-desync-fooling=badseq", tls),
		t("multidisorder+badseq-inc", "--dpi-desync=fake,multidisorder", "--dpi-desync-split-pos=midsld", "--dpi-desync-fooling=badseq", "--dpi-desync-badseq-increment=2", tlsMod),
		t("fakedsplit+ts", "--dpi-desync=fake,fakedsplit", "--dpi-desync-split-pos=1", "--dpi-desync-fooling=ts", tls),
		t("fakedsplit+md5sig+mod", "--dpi-desync=fake,fakedsplit", "--dpi-desync-split-pos=1,midsld", "--dpi-desync-fooling=md5sig", tlsMod),
		t("multisplit+seqovl681", "--dpi-desync=multisplit", "--dpi-desync-split-seqovl=681", "--dpi-desync-split-pos=1", pat),
		t("multisplit+seqovl652", "--dpi-desync=multisplit", "--dpi-desync-split-seqovl=652", "--dpi-desync-split-pos=2", pat),
		t("fake+multisplit+md5", "--dpi-desync=fake,multisplit", "--dpi-desync-split-pos=1,sniext+1", "--dpi-desync-fooling=md5sig", tls),
		t("fake+multisplit+md5badseq", "--dpi-desync=fake,multisplit", "--dpi-desync-split-pos=2", "--dpi-desync-fooling=md5sig,badseq", tlsMod),
		t("hostfakesplit+ts", "--dpi-desync=hostfakesplit", "--dpi-desync-hostfakesplit-mod=host=www.google.com", "--dpi-desync-fooling=ts"),
		t("hostfakesplit+md5", "--dpi-desync=hostfakesplit", "--dpi-desync-hostfakesplit-mod=host=ya.ru", "--dpi-desync-fooling=md5sig"),
		t("fake+split2+md5sig", "--dpi-desync=fake,split2", "--dpi-desync-fooling=md5sig", tls),
		t("fake+autottl", "--dpi-desync=fake", "--dpi-desync-autottl=2", "--dpi-desync-repeats=6", tls),
		t("fake+ttl4", "--dpi-desync=fake", "--dpi-desync-ttl=4", "--dpi-desync-repeats=6", tls),
		t("fake+ttl6+split", "--dpi-desync=fake,split2", "--dpi-desync-ttl=6", tlsMod),
		t("syndata+disorder2", "--dpi-desync=syndata,disorder2", "--dpi-desync-split-pos=1", "--dpi-desync-fooling=md5sig"),
		t("disorder2+badseq", "--dpi-desync=disorder2", "--dpi-desync-split-pos=1", "--dpi-desync-fooling=badseq"),
		t("split2 (простой)", "--dpi-desync=split2", "--dpi-desync-split-pos=2"),
	}
}

func (winBackend) Parallel() int { return 1 } // WinDivert глобальный: одна стратегия за раз

func (winBackend) Start(s Strategy, _ int) (*exec.Cmd, *url.URL, error) {
	exe := filepath.Join(binDir(), "winws.exe")
	if _, err := os.Stat(exe); err != nil {
		return nil, nil, fmt.Errorf("не найден winws.exe рядом с программой")
	}
	args := []string{"--wf-tcp=80,443", "--wf-udp=443,50000-50100"}
	args = append(args, winUDP...)
	args = append(args, s.Args...)
	cmd := exec.Command(exe, expand(args)...)
	cmd.Dir = binDir()
	hideWindow(cmd)
	if err := startChecked(cmd, "winws"); err != nil {
		return nil, nil, err
	}
	return cmd, nil, nil
}

func (winBackend) Enable() error { return nil }
func (winBackend) Disable()      {}
func (winBackend) Cleanup() {
	c := exec.Command("taskkill", "/F", "/IM", "winws.exe")
	hideWindow(c)
	c.Run()
}

// ---------- macOS: byedpi (ciadpi) как локальный SOCKS5 + системный прокси ----------

type macBackend struct{}

const (
	macPort  = "1080" // порт ciadpi
	macFront = "1079" // порт нашего SOCKS с DoH, его видят приложения
)

var front *frontServer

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
		return nil, nil, fmt.Errorf("не найден ciadpi внутри приложения")
	}
	port := strconv.Itoa(1080 + slot)
	args := append([]string{"-i", "127.0.0.1", "-p", port}, s.Args...)
	cmd := exec.Command(exe, args...)
	if err := startChecked(cmd, "ciadpi"); err != nil {
		return nil, nil, err
	}
	u, _ := url.Parse("socks5://127.0.0.1:" + port)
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

func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// runNet выполняет команды networksetup. Если без пароля не вышло, один раз
// просит пароль администратора на весь пакет команд.
func runNet(cmds [][]string) error {
	failed := false
	for _, c := range cmds {
		if err := exec.Command(c[0], c[1:]...).Run(); err != nil {
			failed = true
			break
		}
	}
	if !failed || len(cmds) == 0 {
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
	return exec.Command("osascript", "-e", `do shell script "`+script+`" with administrator privileges`).Run()
}

func (macBackend) Enable() error {
	if front == nil {
		f, err := startFront("127.0.0.1:"+macFront, "127.0.0.1:"+macPort)
		if err != nil {
			return err
		}
		front = f
	}
	var cmds [][]string
	for _, s := range macServices() {
		cmds = append(cmds,
			[]string{"networksetup", "-setsocksfirewallproxy", s, "127.0.0.1", macFront},
			[]string{"networksetup", "-setsocksfirewallproxystate", s, "on"})
	}
	return runNet(cmds)
}

func (macBackend) Disable() {
	if front != nil {
		front.stop()
		front = nil
	}
	var cmds [][]string
	for _, s := range macServices() {
		cmds = append(cmds, []string{"networksetup", "-setsocksfirewallproxystate", s, "off"})
	}
	runNet(cmds)
}

// Cleanup выключает системный прокси только если он указывает на наш порт.
func (macBackend) Cleanup() {
	exec.Command("pkill", "-x", "ciadpi").Run()
	var cmds [][]string
	for _, s := range macServices() {
		out, _ := exec.Command("networksetup", "-getsocksfirewallproxy", s).Output()
		t := string(out)
		if strings.Contains(t, "Enabled: Yes") && strings.Contains(t, "Server: 127.0.0.1") && (strings.Contains(t, "Port: "+macFront) || strings.Contains(t, "Port: "+macPort)) {
			cmds = append(cmds, []string{"networksetup", "-setsocksfirewallproxystate", s, "off"})
		}
	}
	runNet(cmds)
}
