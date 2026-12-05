package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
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
	Disable() error
	// Recheck проверяет, что обход действительно применён к трафику пользователя.
	Recheck() error
	// Cleanup убирает только наши хвосты от прошлого запуска goob.
	Cleanup()
	// ProxyAddr - адрес, который видит пользователь ("" если прокси не нужен).
	ProxyAddr() string
	Name() string
}

func newBackend() backend {
	return platformBackend()
}

// ---------- процессы ----------

// proc следит за одним дочерним процессом. Дочерние процессы запускаются
// только через startChecked, поэтому мы всегда знаем, кого именно гасить:
// чужие winws/ciadpi (установленный zapret, чужая копия byedpi) не трогаем.
type proc struct {
	cmd  *exec.Cmd
	done chan struct{}
	err  error
}

var live = struct {
	sync.Mutex
	m map[*exec.Cmd]*proc
}{m: map[*exec.Cmd]*proc{}}

func track(cmd *exec.Cmd) *proc {
	p := &proc{cmd: cmd, done: make(chan struct{})}
	live.Lock()
	live.m[cmd] = p
	live.Unlock()
	go func() {
		p.err = cmd.Wait()
		close(p.done)
	}()
	return p
}

// alive сообщает, что процесс ещё работает.
func (p *proc) alive() bool {
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}

func waitDone(cmd *exec.Cmd, d time.Duration) bool {
	live.Lock()
	p := live.m[cmd]
	live.Unlock()
	if p == nil {
		return true
	}
	select {
	case <-p.done:
		return true
	case <-time.After(d):
		return false
	}
}

// startChecked запускает процесс и, если он завершился сразу (неверные аргументы,
// неподдерживаемая опция, нет прав, драйвер не загрузился), возвращает его вывод
// как ошибку. Вывод читается в отдельной горутине с ограничением размера.
func startChecked(cmd *exec.Cmd, who string) error {
	var (
		mu  sync.Mutex
		out bytes.Buffer
	)
	w := &boundedWriter{limit: 8 << 10, dst: &out, mu: &mu}
	cmd.Stdout, cmd.Stderr = w, w
	if err := cmd.Start(); err != nil {
		return err
	}
	p := track(cmd)
	// Даём процессу либо упасть, либо подтвердить, что он жив.
	select {
	case <-p.done:
		mu.Lock()
		msg := strings.TrimSpace(out.String())
		mu.Unlock()
		if msg == "" {
			if p.err != nil {
				msg = p.err.Error()
			} else {
				msg = "процесс завершился"
			}
		}
		return fmt.Errorf("%s завершился сразу: %s", who, truncate(msg, 300))
	case <-time.After(700 * time.Millisecond):
	}
	return nil
}

type boundedWriter struct {
	limit int
	dst   *bytes.Buffer
	mu    *sync.Mutex
}

func (w *boundedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if room := w.limit - w.dst.Len(); room > 0 {
		if len(p) > room {
			w.dst.Write(p[:room])
		} else {
			w.dst.Write(p)
		}
	}
	return len(p), nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func kill(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	cmd.Process.Kill()
	waitDone(cmd, 3*time.Second)
	live.Lock()
	delete(live.m, cmd)
	live.Unlock()
}

// killAll гасит только процессы, запущенные этим экземпляром goob.
func killAll() {
	live.Lock()
	cmds := make([]*exec.Cmd, 0, len(live.m))
	for c := range live.m {
		cmds = append(cmds, c)
	}
	live.Unlock()
	for _, c := range cmds {
		kill(c)
	}
}

// ---------- пути ----------

func binDir() string {
	if d := engineDir(); d != "" {
		return d // Windows: встроенный движок, распакованный в LocalAppData
	}
	exe, err := os.Executable()
	if err != nil || exe == "" {
		if wd, werr := os.Getwd(); werr == nil {
			return wd
		}
		return "."
	}
	if resolved, rerr := filepath.EvalSymlinks(exe); rerr == nil {
		exe = resolved
	}
	return filepath.Dir(exe)
}

func configDir() (string, error) {
	d, err := os.UserConfigDir()
	if err != nil || d == "" {
		return "", errors.New("не удалось определить папку настроек")
	}
	return filepath.Join(d, "goob"), nil
}

// shQuote экранирует аргумент для sh, чтобы он пережил «do shell script».
// Нужно на macOS, отдаётся в runshell-слое и покрыто тестом.
func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func expand(args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = strings.ReplaceAll(a, "{bin}", binDir())
	}
	return out
}

// ---------- кэш выбранной стратегии ----------

func cachePath() string {
	d, err := configDir()
	if err != nil {
		return ""
	}
	return filepath.Join(d, "cache.json")
}

func loadCache() string {
	p := cachePath()
	if p == "" {
		return ""
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	var m map[string]string
	if json.Unmarshal(data, &m) != nil {
		return ""
	}
	return m["strategy"]
}

func saveCache(name string) {
	p := cachePath()
	if p == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return
	}
	data, err := json.Marshal(map[string]string{"strategy": name})
	if err != nil {
		return
	}
	_ = os.WriteFile(p, data, 0o644)
}

func clearCache() {
	if p := cachePath(); p != "" {
		_ = os.Remove(p)
	}
}
