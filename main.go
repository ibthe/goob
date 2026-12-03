// goob: автоподбор стратегии обхода DPI поверх zapret (Windows) и byedpi (macOS).
// Запуск: Windows - от администратора; macOS - обычный (networksetup может спросить пароль).
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Цели проверки: сервисы, которые обычно режутся. Успех = TLS-рукопожатие и любой HTTP-ответ.
var targets = []string{
	"https://www.youtube.com",
	"https://i.ytimg.com",
	"https://discord.com",
	"https://gateway.discord.gg",
	"https://web.telegram.org",
	"https://www.instagram.com",
	"https://www.facebook.com",
	"https://rutracker.org",
}

type Strategy struct {
	Name string
	Args []string // {bin} заменяется на папку с бинарниками
}

var (
	speedURL = flag.String("speed-url", "", "прямая ссылка на видеопоток googlevideo (из DevTools браузера) для замера скорости")
	minSpeed = flag.Float64("min-speed", 500, "минимальная скорость для speed-url, КБ/с")
	seq      = flag.Bool("sequential", false, "проверять стратегии по одной (отключить параллельный подбор на macOS)")
)

// total: обычные цели + проверка googlevideo.
func total() int { return len(targets) + 1 }

type backend interface {
	Strategies() []Strategy
	// Start запускает стратегию. slot нужен для параллельной проверки (отдельный порт).
	// Возвращает прокси для проверки (nil = прямое соединение).
	Start(s Strategy, slot int) (*exec.Cmd, *url.URL, error)
	Parallel() int // сколько стратегий можно проверять одновременно
	Enable()
	Disable()
}

func main() {
	flag.Parse()
	b := newBackend()
	cache := loadCache()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	defer b.Disable()

	for {
		s, ok := choose(b, cache)
		if !ok {
			fmt.Println("Рабочая стратегия не найдена. Вероятно, блокировка по IP: нужен туннель/VPN.")
			return
		}
		saveCache(s.Name)
		cache = s.Name
		fmt.Println("Выбрана стратегия:", s.Name)

		cmd, proxy, err := b.Start(s, 0)
		if err != nil {
			fmt.Println("Не удалось запустить:", err)
			return
		}
		b.Enable()

		// Сторож: раз в 5 минут перепроверяем, при деградации подбираем заново.
		tick := time.NewTicker(5 * time.Minute)
		restart := false
	loop:
		for {
			select {
			case <-stop:
				kill(cmd)
				return
			case <-tick.C:
				n, _ := probe(proxy)
				bad := n < total()/2
				if !bad && *speedURL != "" && speed(proxy) < *minSpeed*1024 {
					bad = true
				}
				if bad {
					fmt.Println("Качество упало, подбираю заново...")
					restart = true
					break loop
				}
			}
		}
		tick.Stop()
		kill(cmd)
		b.Disable()
		if !restart {
			return
		}
		cache = ""
		time.Sleep(time.Second)
	}
}

type result struct {
	n      int
	failed []string
	speed  float64 // байт/с, 0 если не мерили
}

func (r result) ok() bool {
	return r.n == total() && (*speedURL == "" || r.speed >= *minSpeed*1024)
}

func choose(b backend, cached string) (Strategy, bool) {
	list := b.Strategies()
	// Кэшированная стратегия идёт первой.
	for i, s := range list {
		if s.Name == cached && i > 0 {
			list[0], list[i] = list[i], list[0]
		}
	}
	par := b.Parallel()
	if *seq || par < 1 {
		par = 1
	}
	var best Strategy
	var bestR result
	for i := 0; i < len(list); i += par {
		batch := list[i:min(i+par, len(list))]
		cmds := make([]*exec.Cmd, len(batch))
		proxies := make([]*url.URL, len(batch))
		res := make([]result, len(batch))
		for j, s := range batch {
			cmd, p, err := b.Start(s, j)
			if err != nil {
				fmt.Println("пропуск", s.Name, err)
				continue
			}
			cmds[j], proxies[j] = cmd, p
		}
		time.Sleep(1500 * time.Millisecond)

		var wg sync.WaitGroup
		for j := range batch {
			if cmds[j] == nil {
				continue
			}
			wg.Add(1)
			go func(j int) {
				defer wg.Done()
				res[j].n, res[j].failed = probe(proxies[j])
			}(j)
		}
		wg.Wait()
		// Замер скорости строго по очереди, чтобы стратегии не делили канал.
		for j := range batch {
			if cmds[j] != nil && res[j].n == total() && *speedURL != "" {
				res[j].speed = speed(proxies[j])
			}
		}
		for _, c := range cmds {
			kill(c)
		}
		time.Sleep(500 * time.Millisecond)

		for j, s := range batch {
			if cmds[j] == nil {
				continue
			}
			r := res[j]
			sp := ""
			if r.speed > 0 {
				sp = fmt.Sprintf("  %.0f КБ/с", r.speed/1024)
			}
			fmt.Printf("%-28s %d/%d%s  не прошли: %s\n", s.Name, r.n, total(), sp, strings.Join(r.failed, ", "))
			if r.ok() {
				return s, true
			}
			if r.n > bestR.n || (r.n == bestR.n && r.speed > bestR.speed) {
				best, bestR = s, r
			}
		}
	}
	return best, bestR.n > 0
}

func newClient(proxy *url.URL, timeout time.Duration) *http.Client {
	tr := &http.Transport{DisableKeepAlives: true}
	if proxy != nil {
		tr.Proxy = http.ProxyURL(proxy)
	}
	return &http.Client{Transport: tr, Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func probe(proxy *url.URL) (int, []string) {
	client := newClient(proxy, 6*time.Second)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	var failed []string
	record := func(name string, pass bool) {
		mu.Lock()
		defer mu.Unlock()
		if pass {
			ok++
		} else {
			failed = append(failed, name)
		}
	}
	for _, t := range targets {
		wg.Add(1)
		go func(t string) {
			defer wg.Done()
			resp, err := client.Get(t)
			if err == nil {
				resp.Body.Close()
			}
			record(strings.TrimPrefix(t, "https://"), err == nil)
		}(t)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		record("googlevideo", gvCheck(client))
	}()
	wg.Wait()
	return ok, failed
}

// gvCheck: берёт реальный кэш-сервер YouTube у redirector и проверяет TLS до него.
// Если список получен, но хост не распознан, проверка считается пройденной (неопределённо).
func gvCheck(client *http.Client) bool {
	resp, err := client.Get("https://redirector.googlevideo.com/report_mapping?di=no")
	if err != nil {
		return false
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	for _, f := range strings.Fields(string(body)) {
		if strings.HasSuffix(f, ".googlevideo.com") {
			r2, err := client.Get("https://" + f + "/generate_204")
			if err != nil {
				return false
			}
			r2.Body.Close()
			return true
		}
	}
	return true
}

// speed: скорость скачивания speed-url в байт/с за максимум 8 секунд.
// Замедление (throttling) проявляется низкой скоростью, а не ошибкой.
func speed(proxy *url.URL) float64 {
	client := newClient(proxy, 8*time.Second)
	resp, err := client.Get(*speedURL)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	start := time.Now()
	n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, 8<<20))
	d := time.Since(start).Seconds()
	if d < 0.05 {
		d = 0.05
	}
	return float64(n) / d
}

func kill(cmd *exec.Cmd) {
	if cmd != nil && cmd.Process != nil {
		cmd.Process.Kill()
		cmd.Wait()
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

func newBackend() backend {
	switch runtime.GOOS {
	case "windows":
		return winBackend{}
	case "darwin":
		return macBackend{}
	}
	fmt.Println("Поддерживаются только Windows и macOS")
	os.Exit(1)
	return nil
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
	args := []string{"--wf-tcp=80,443", "--wf-udp=443,50000-50100"}
	args = append(args, winUDP...)
	args = append(args, s.Args...)
	cmd := exec.Command(filepath.Join(binDir(), "winws.exe"), expand(args)...)
	cmd.Dir = binDir()
	return cmd, nil, cmd.Start()
}
func (winBackend) Enable()         {}
func (winBackend) Disable()        {}

// ---------- macOS: byedpi (ciadpi) как локальный SOCKS5 + системный прокси ----------

type macBackend struct{}

const macPort = "1080"

func (macBackend) Strategies() []Strategy {
	m := func(name string, a ...string) Strategy { return Strategy{name, a} }
	return []Strategy{
		m("split+tlsrec", "--split", "1+s", "--tlsrec", "1+s"),
		m("disorder+tlsrec", "--disorder", "1", "--tlsrec", "1+s"),
		m("split+disorder+tlsrec", "--split", "1", "--disorder", "3+s", "--tlsrec", "1+s"),
		m("tlsrec only", "--tlsrec", "3+s"),
		m("split midsld", "--split", "1", "--split", "3+s"),
		m("oob+split", "--oob", "1+s", "--split", "3+s"),
		m("disoob+tlsrec", "--disoob", "1+s", "--tlsrec", "1+s"),
		m("disoob+split", "--disoob", "1", "--split", "5+s"),
		m("fake-ttl8+md5+split", "--fake", "-1", "--ttl", "8", "--md5sig", "--split", "1+s"),
		m("fake-ttl5+sni+disorder", "--fake", "-1", "--ttl", "5", "--fake-sni", "www.google.com", "--disorder", "1+s"),
		m("fake-ttl6+tlsrec", "--fake", "-1", "--ttl", "6", "--md5sig", "--tlsrec", "1+s"),
		m("fake-sni+split", "--fake", "-1", "--ttl", "8", "--fake-sni", "ya.ru", "--split", "2+s"),
		m("drop-sack+disorder", "--drop-sack", "--disorder", "1+s", "--tlsrec", "1+s"),
		m("auto torst+split", "--auto=torst,redirect,ssl_err", "--split", "1+s", "--tlsrec", "1+s"),
	}
}

func (macBackend) Parallel() int { return 4 } // у каждого слота свой порт

func (macBackend) Start(s Strategy, slot int) (*exec.Cmd, *url.URL, error) {
	port := strconv.Itoa(1080 + slot)
	args := append([]string{"-i", "127.0.0.1", "-p", port}, s.Args...)
	cmd := exec.Command(filepath.Join(binDir(), "ciadpi"), args...)
	u, _ := url.Parse("socks5://127.0.0.1:" + port)
	return cmd, u, cmd.Start()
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

func (macBackend) Enable() {
	for _, s := range macServices() {
		exec.Command("networksetup", "-setsocksfirewallproxy", s, "127.0.0.1", macPort).Run()
		exec.Command("networksetup", "-setsocksfirewallproxystate", s, "on").Run()
	}
}
func (macBackend) Disable() {
	for _, s := range macServices() {
		exec.Command("networksetup", "-setsocksfirewallproxystate", s, "off").Run()
	}
}
