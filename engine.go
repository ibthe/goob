package main

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Check - результат проверки одного сервиса.
type Check struct {
	Name string
	OK   bool
	Err  string // причина неудачи: таймаут, сброс, DNS и т.д.
}

type Phase int

const (
	PhaseOff Phase = iota
	PhaseSearching
	PhaseOn
	PhaseError
)

// State - то, что видит интерфейс.
type State struct {
	Phase    Phase
	Strategy string
	Checks   []Check
	Message  string
	Speed    float64 // КБ/с, 0 если не измеряли
}

var targets = []struct{ Label, URL string }{
	{"YouTube", "https://www.youtube.com"},
	{"YouTube (картинки)", "https://i.ytimg.com"},
	{"Discord", "https://discord.com"},
	{"Discord (gateway)", "https://gateway.discord.gg"},
	{"Telegram Web", "https://web.telegram.org"},
	{"Instagram", "https://www.instagram.com"},
	{"Facebook", "https://www.facebook.com"},
	{"X (Twitter)", "https://x.com"},
}

type Engine struct {
	b        backend
	OnLog    func(string)
	OnState  func(State)
	SpeedURL string
	MinSpeed float64 // КБ/с для SpeedURL
	Custom   string  // свои параметры движка, пробуются первыми
	baseOK   int     // сколько целей открывается без обхода

	mu       sync.Mutex
	running  bool
	stop     chan struct{}
	done     chan struct{}
	startErr string
}

func NewEngine(b backend) *Engine { return &Engine{b: b, MinSpeed: 500} }

func (e *Engine) logf(format string, a ...any) {
	if e.OnLog != nil {
		e.OnLog(fmt.Sprintf(format, a...))
	}
}

func (e *Engine) set(s State) {
	if e.OnState != nil {
		e.OnState(s)
	}
}

func (e *Engine) Running() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.running
}

func (e *Engine) stopped() bool {
	select {
	case <-e.stop:
		return true
	default:
		return false
	}
}

func (e *Engine) sleep(d time.Duration) bool {
	select {
	case <-time.After(d):
		return true
	case <-e.stop:
		return false
	}
}

// Start запускает подбор и работу в фоне. force=true игнорирует сохранённую стратегию.
func (e *Engine) Start(force bool) {
	e.mu.Lock()
	if e.running {
		e.mu.Unlock()
		return
	}
	e.running = true
	e.stop = make(chan struct{})
	e.done = make(chan struct{})
	e.mu.Unlock()
	go e.run(force)
}

// Stop останавливает работу и ждёт завершения.
func (e *Engine) Stop() {
	e.mu.Lock()
	if !e.running {
		e.mu.Unlock()
		return
	}
	select {
	case <-e.stop:
	default:
		close(e.stop)
	}
	done := e.done
	e.mu.Unlock()
	<-done
}

func countOK(cs []Check) int {
	n := 0
	for _, c := range cs {
		if c.OK {
			n++
		}
	}
	return n
}

type result struct {
	checks []Check
	speed  float64 // байт/с
}

func (e *Engine) good(r result) bool {
	if len(r.checks) == 0 || countOK(r.checks) != len(r.checks) {
		return false
	}
	return e.SpeedURL == "" || r.speed >= e.MinSpeed*1024
}

func (e *Engine) run(force bool) {
	defer func() {
		e.b.Disable()
		e.mu.Lock()
		e.running = false
		e.mu.Unlock()
		close(e.done)
	}()
	e.b.Cleanup()
	base := probe(nil)
	e.baseOK = countOK(base)
	e.logf("Без обхода открывается %d из %d. %s", countOK(base), len(base), describeFails(base))
	cache := ""
	if !force {
		cache = loadCache()
	}
	for {
		e.set(State{Phase: PhaseSearching, Message: "Подбираю стратегию…"})
		e.startErr = ""
		s, checks, ok := e.choose(cache)
		if e.stopped() {
			e.set(State{Phase: PhaseOff})
			return
		}
		if !ok {
			msg := "Рабочая стратегия не найдена. Возможно, блокировка идёт по IP, тогда нужен VPN."
			if e.startErr != "" {
				msg = "Не удалось запустить движок обхода: " + e.startErr
			}
			e.set(State{Phase: PhaseError, Checks: checks, Message: msg})
			return
		}
		saveCache(s.Name)
		cache = s.Name
		e.logf("Выбрана стратегия: %s", s.Name)

		cmd, proxy, err := e.b.Start(s, 0)
		if err != nil {
			e.set(State{Phase: PhaseError, Message: "Не удалось запустить: " + err.Error()})
			return
		}
		if err := e.b.Enable(); err != nil {
			e.logf("Системный прокси не включён: %v", err)
		}

		checks = probe(proxy)
		sp := 0.0
		if e.SpeedURL != "" {
			sp = speed(proxy, e.SpeedURL)
		}
		e.set(State{Phase: PhaseOn, Strategy: s.Name, Checks: checks, Speed: sp / 1024,
			Message: "Стратегия: " + s.Name})

		tick := time.NewTicker(5 * time.Minute)
	watch:
		for {
			select {
			case <-e.stop:
				tick.Stop()
				kill(cmd)
				e.set(State{Phase: PhaseOff})
				return
			case <-tick.C:
				checks = probe(proxy)
				sp = 0
				if e.SpeedURL != "" {
					sp = speed(proxy, e.SpeedURL)
				}
				e.set(State{Phase: PhaseOn, Strategy: s.Name, Checks: checks, Speed: sp / 1024,
					Message: "Стратегия: " + s.Name})
				bad := countOK(checks) < len(checks)/2 || (e.SpeedURL != "" && sp < e.MinSpeed*1024)
				if bad {
					e.logf("Качество упало, подбираю заново")
					break watch
				}
			}
		}
		tick.Stop()
		kill(cmd)
		e.b.Disable()
		cache = ""
		if !e.sleep(time.Second) {
			e.set(State{Phase: PhaseOff})
			return
		}
	}
}

func (e *Engine) choose(cached string) (Strategy, []Check, bool) {
	list := e.b.Strategies()
	if args := strings.Fields(e.Custom); len(args) > 0 {
		list = append([]Strategy{{Name: "Свои параметры", Args: args}}, list...)
		cached = "Свои параметры"
	}
	for i, s := range list {
		if s.Name == cached && i > 0 {
			list[0], list[i] = list[i], list[0]
		}
	}
	par := e.b.Parallel()
	if par < 1 {
		par = 1
	}
	var best Strategy
	var bestR result
	haveBest := false
	for i := 0; i < len(list); i += par {
		if e.stopped() {
			return best, bestR.checks, false
		}
		batch := list[i:min(i+par, len(list))]
		e.set(State{Phase: PhaseSearching,
			Message: fmt.Sprintf("Проверяю стратегии %d–%d из %d…", i+1, i+len(batch), len(list))})

		cmds := make([]*exec.Cmd, len(batch))
		proxies := make([]*url.URL, len(batch))
		res := make([]result, len(batch))
		for j, s := range batch {
			cmd, p, err := e.b.Start(s, j)
			if err != nil {
				e.startErr = err.Error()
				e.logf("Пропуск %s: %v", s.Name, err)
				continue
			}
			cmds[j], proxies[j] = cmd, p
		}
		e.sleep(1500 * time.Millisecond)

		var wg sync.WaitGroup
		for j := range batch {
			if cmds[j] == nil {
				continue
			}
			wg.Add(1)
			go func(j int) {
				defer wg.Done()
				res[j].checks = probe(proxies[j])
			}(j)
		}
		wg.Wait()
		// Замер скорости по очереди, чтобы стратегии не делили канал.
		for j := range batch {
			if cmds[j] != nil && e.SpeedURL != "" && countOK(res[j].checks) == len(res[j].checks) {
				res[j].speed = speed(proxies[j], e.SpeedURL)
			}
		}
		for _, c := range cmds {
			kill(c)
		}
		e.sleep(500 * time.Millisecond)

		for j, s := range batch {
			if cmds[j] == nil {
				continue
			}
			r := res[j]
			sp := ""
			if r.speed > 0 {
				sp = fmt.Sprintf(", %.0f КБ/с", r.speed/1024)
			}
			e.logf("%s: %d/%d%s %s", s.Name, countOK(r.checks), len(r.checks), sp, describeFails(r.checks))
			if e.good(r) {
				return s, r.checks, true
			}
			if !haveBest || countOK(r.checks) > countOK(bestR.checks) ||
				(countOK(r.checks) == countOK(bestR.checks) && r.speed > bestR.speed) {
				best, bestR, haveBest = s, r, true
			}
		}
	}
	// Полного прохождения нет: берём лучшую, если она открывает больше, чем прямое соединение.
	if haveBest && countOK(bestR.checks) > e.baseOK {
		return best, bestR.checks, true
	}
	return best, bestR.checks, false
}

func newClient(proxy *url.URL, timeout time.Duration) *http.Client {
	tr := &http.Transport{DisableKeepAlives: true}
	if proxy != nil {
		tr.Proxy = http.ProxyURL(proxy)
	}
	return &http.Client{Transport: tr, Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func probe(proxy *url.URL) []Check {
	client := newClient(proxy, 6*time.Second)
	checks := make([]Check, len(targets)+1)
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(i int, label, u string) {
			defer wg.Done()
			resp, err := client.Get(u)
			if err == nil {
				resp.Body.Close()
			}
			checks[i] = Check{Name: label, OK: err == nil, Err: classify(err)}
		}(i, t.Label, t.URL)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		err := gvCheck(client)
		checks[len(targets)] = Check{Name: "YouTube (видео)", OK: err == nil, Err: classify(err)}
	}()
	wg.Wait()
	return checks
}

// gvCheck берёт реальный кэш-сервер YouTube у redirector и проверяет TLS до него.
// Если список получен, но хост не распознан, проверка считается пройденной.
func gvCheck(client *http.Client) error {
	resp, err := client.Get("https://redirector.googlevideo.com/report_mapping?di=no")
	if err != nil {
		return err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	for _, f := range strings.Fields(string(body)) {
		if strings.HasSuffix(f, ".googlevideo.com") {
			r2, err := client.Get("https://" + f + "/generate_204")
			if err != nil {
				return err
			}
			r2.Body.Close()
			return nil
		}
	}
	return nil
}

// classify переводит ошибку соединения в понятную причину.
func classify(err error) string {
	if err == nil {
		return ""
	}
	m := err.Error()
	switch {
	case strings.Contains(m, "timeout"), strings.Contains(m, "deadline"):
		return "таймаут"
	case strings.Contains(m, "reset"):
		return "сброс RST"
	case strings.Contains(m, "EOF"):
		return "обрыв EOF"
	case strings.Contains(m, "refused"):
		return "порт закрыт"
	case strings.Contains(m, "no such host"), strings.Contains(m, "lookup"):
		return "DNS"
	case strings.Contains(m, "tls"), strings.Contains(m, "certificate"):
		return "ошибка TLS"
	}
	if len(m) > 50 {
		m = m[len(m)-50:]
	}
	return m
}

func describeFails(cs []Check) string {
	var p []string
	for _, c := range cs {
		if !c.OK {
			p = append(p, c.Name+" ("+c.Err+")")
		}
	}
	if len(p) == 0 {
		return ""
	}
	return "Не прошли: " + strings.Join(p, ", ")
}

// speed: скорость скачивания ссылки в байт/с за максимум 8 секунд.
func speed(proxy *url.URL, link string) float64 {
	client := newClient(proxy, 8*time.Second)
	resp, err := client.Get(link)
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
