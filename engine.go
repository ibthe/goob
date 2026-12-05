package main

import (
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"
)

// Check - результат проверки одного сервиса.
type Check struct {
	Name     string
	OK       bool
	Err      string // причина неудачи: таймаут, сброс, DNS и т.д.
	Critical bool   // без этого сервиса обход нельзя считать рабочим
	Skipped  bool   // проверить не удалось (ссылка недоступна и т.п.)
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
	Progress float64 // 0..1, только во время подбора
}

type target struct {
	Label    string
	URL      string
	Critical bool
	// Marker, если задан, должен присутствовать в теле ответа. Нужен, чтобы
	// страница-заглушка провайдера не считалась успехом.
	Marker string
	// NotFoundContentType разрешает только ожидаемый HTTP 404, если сервер
	// вернул указанный Content-Type. Это нужно, например, для корня i.ytimg.com:
	// CDN отвечает 404 image/jpeg, хотя TLS и сам CDN доступны.
	NotFoundContentType string
	// WebSocket проверяет полноценный HTTP Upgrade, а не GET корня gateway-хоста.
	WebSocket bool
}

var targets = []target{
	{"YouTube", "https://www.youtube.com", true, "", "", false},
	{"YouTube (картинки)", "https://i.ytimg.com", false, "", "image/jpeg", false},
	{"Discord", "https://discord.com", false, "", "", false},
	{"Discord (gateway)", "https://gateway.discord.gg/?v=10&encoding=json", true, "", "", true},
	{"Telegram Web", "https://web.telegram.org", false, "", "", false},
	{"Telegram Web (запасной)", "https://webk.telegram.org", false, "", "", false},
	{"Instagram", "https://www.instagram.com", false, "", "", false},
	{"Facebook", "https://www.facebook.com", false, "", "", false},
	{"X (Twitter)", "https://x.com", false, "", "", false},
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
	stopErr  error // прокси не восстановлен; требуется повторная попытка Disable()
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

// ProxyAddr - адрес, который нужен приложениям, не читающим системный прокси.
func (e *Engine) ProxyAddr() string {
	if e.b == nil {
		return ""
	}
	return e.b.ProxyAddr()
}

func (e *Engine) Running() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.running
}

// NeedsCleanup сообщает, что предыдущая остановка не смогла восстановить
// системные настройки прокси. В этом состоянии повторная кнопка должна
// повторить остановку, а не запускать новый движок поверх старого.
func (e *Engine) NeedsCleanup() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.stopErr != nil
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
	if e.stopErr != nil {
		err := e.stopErr
		e.mu.Unlock()
		e.set(State{Phase: PhaseError, Message: "Сначала восстановите системные настройки прокси: " + err.Error()})
		return
	}
	e.running = true
	e.stop = make(chan struct{})
	e.done = make(chan struct{})
	e.mu.Unlock()
	go e.run(force)
}

// Stop останавливает работу и ждёт завершения. Ожидание ограничено: подбор
// может сидеть в сетевом запросе или в запросе пароля администратора, и
// вешать интерфейс на минуты нельзя.
func (e *Engine) Stop() error {
	e.mu.Lock()
	if !e.running {
		prior := e.stopErr
		e.mu.Unlock()
		if prior == nil {
			return nil
		}
		if err := e.b.Disable(); err != nil {
			wrapped := fmt.Errorf("не удалось восстановить системные настройки прокси: %w", err)
			e.set(State{Phase: PhaseError, Message: wrapped.Error()})
			return wrapped
		}
		killAll()
		e.mu.Lock()
		e.stopErr = nil
		e.mu.Unlock()
		e.set(State{Phase: PhaseOff})
		return nil
	}
	select {
	case <-e.stop:
	default:
		close(e.stop)
	}
	done := e.done
	e.mu.Unlock()

	select {
	case <-done:
	case <-time.After(6 * time.Second):
		err := errors.New("остановка ещё не завершена; повторите попытку после завершения операции macOS")
		e.logf("%v", err)
		return err
	}
	e.mu.Lock()
	err := e.stopErr
	e.mu.Unlock()
	return err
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

func countCriticalOK(cs []Check) int {
	n := 0
	for _, c := range cs {
		if c.Critical && c.OK {
			n++
		}
	}
	return n
}

func countCritical(cs []Check) int {
	n := 0
	for _, c := range cs {
		if c.Critical {
			n++
		}
	}
	return n
}

type result struct {
	checks        []Check
	speed         float64 // байт/с
	speedMeasured bool
}

// pass - проходят ли проверки без учёта скорости. Все критичные сервисы
// должны открываться, остальных - хотя бы половина.
// Раньше подбор требовал 9/9, сторож соглашался на 5/9, а запасной вариант
// брал любую стратегию лучше прямого соединения: три разных ответа на один вопрос.
func pass(cs []Check) bool {
	if len(cs) == 0 {
		return false
	}
	if cc, ct := countCriticalOK(cs), countCritical(cs); ct > 0 && cc < ct {
		return false
	}
	return countOK(cs) >= (len(cs)+1)/2
}

// working - то же плюс порог скорости. speedMeasured отдельно: 0 байт/с
// при включённом замере означает «не удалось скачать», а не «не мерили».
func (e *Engine) working(r result) bool {
	if !pass(r.checks) {
		return false
	}
	if e.SpeedURL == "" || !r.speedMeasured {
		return true
	}
	return r.speed >= e.MinSpeed*1024
}

func (e *Engine) run(force bool) {
	backendEnabled := false
	var disableErr error
	disableBackend := func() error {
		if !backendEnabled {
			return nil
		}
		disableErr = e.b.Disable()
		if disableErr == nil {
			backendEnabled = false
		}
		return disableErr
	}
	defer func() {
		if backendEnabled && disableErr == nil {
			disableBackend()
		}
		if disableErr != nil {
			wrapped := fmt.Errorf("не удалось восстановить системные настройки прокси: %w", disableErr)
			e.logf("%v", wrapped)
			e.mu.Lock()
			e.stopErr = wrapped
			e.mu.Unlock()
			e.set(State{Phase: PhaseError, Message: wrapped.Error()})
		} else {
			killAll()
			e.mu.Lock()
			e.stopErr = nil
			e.mu.Unlock()
		}
		e.mu.Lock()
		e.running = false
		e.mu.Unlock()
		close(e.done)
	}()
	e.b.Cleanup()
	// Cleanup is deliberately non-interactive for crash recovery. If macOS
	// still has a stale proxy after that best-effort pass, run the normal
	// restoration path now (which can request administrator permission)
	// before probing the network or claiming that no bypass is needed.
	if err := e.b.Disable(); err != nil {
		disableErr = err
		e.set(State{Phase: PhaseError,
			Message: "Не удалось восстановить прежние настройки системного прокси: " + err.Error()})
		return
	}
	e.logf("Версия %s, движок: %s", version, e.b.Name())

	base := probe(nil)
	e.baseOK = countOK(base)
	e.set(State{Phase: PhaseSearching, Message: "Проверяю доступность без обхода…", Checks: base})
	e.logf("Без обхода открывается %d из %d. %s", countOK(base), len(base), describeFails(base))

	// Если ничего не заблокировано, обход не нужен: раньше в этом случае
	// запускались все стратегии и человек получал «стратегия не найдена».
	if e.baseOK == len(base) {
		e.set(State{Phase: PhaseOff, Checks: base,
			Message: "Блокировок не обнаружено: все сервисы открываются без обхода"})
		return
	}

	all := e.b.Strategies()
	cache := ""
	if !force {
		cache = loadCache()
	}
	for {
		e.set(State{Phase: PhaseSearching, Message: "Подбираю стратегию…"})
		e.startErr = ""
		s, checks, ok := e.choose(cache, all)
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
		e.logf("Выбрана стратегия: %s", s.Name)

		cmd, proxy, err := e.b.Start(s, 0)
		if err != nil {
			e.set(State{Phase: PhaseError, Message: "Не удалось запустить: " + err.Error()})
			return
		}
		// Enable может частично изменить настройки даже при ошибке.
		// Оставляем процесс живым до завершения безопасного восстановления.
		backendEnabled = true
		if err := e.b.Enable(); err != nil {
			e.logf("Не удалось применить обход: %v", err)
			e.set(State{Phase: PhaseError, Checks: checks,
				Message: "Обход найден, но не применяется: " + err.Error()})
			return
		}
		if err := e.b.Recheck(); err != nil {
			e.logf("Проверка применения обхода не прошла: %v", err)
			e.set(State{Phase: PhaseError, Checks: checks,
				Message: "Обход не применяется: " + err.Error()})
			return
		}
		// On macOS the system is configured with an HTTP proxy. Switch the
		// final probe from ciadpi's private SOCKS port to the user-facing front
		// listener, so "Работает" proves the same protocol apps actually use.
		if addr := e.b.ProxyAddr(); addr != "" {
			systemProxy, parseErr := url.Parse("http://" + addr)
			if parseErr != nil {
				e.set(State{Phase: PhaseError, Checks: checks,
					Message: "Не удалось проверить системный прокси: " + parseErr.Error()})
				return
			}
			proxy = systemProxy
		}

		// Перепроверяем на только что запущенном движке: choose() проверял
		// его копию в другом слоте, и «Работает» на мёртвом процессе - худший
		// вариант для такой программы.
		checks = probe(proxy)
		sp, measured := 0.0, false
		if e.SpeedURL != "" {
			sp, measured = speed(proxy, e.SpeedURL), true
		}
		if !e.working(result{checks: checks, speed: sp, speedMeasured: measured}) {
			if err := disableBackend(); err != nil {
				e.set(State{Phase: PhaseError, Checks: checks,
					Message: "Не удалось восстановить системные настройки после неудачной стратегии: " + err.Error()})
				return
			}
			kill(cmd)
			e.logf("После запуска обход не работает (%d из %d). Продолжаю подбор.",
				countOK(checks), len(checks))
			cache = ""
			clearCache()
			if !e.sleep(time.Second) {
				e.set(State{Phase: PhaseOff})
				return
			}
			continue
		}
		saveCache(s.Name)
		e.set(State{Phase: PhaseOn, Strategy: s.Name, Checks: checks, Speed: sp / 1024,
			Message: "Стратегия: " + s.Name, Progress: 1})

		tick := time.NewTicker(5 * time.Minute)
	watch:
		for {
			select {
			case <-e.stop:
				tick.Stop()
				e.set(State{Phase: PhaseOff})
				return
			case <-tick.C:
				checks = probe(proxy)
				sp, measured := 0.0, false
				if e.SpeedURL != "" {
					sp, measured = speed(proxy, e.SpeedURL), true
				}
				e.set(State{Phase: PhaseOn, Strategy: s.Name, Checks: checks, Speed: sp / 1024,
					Message: "Стратегия: " + s.Name, Progress: 1})
				if !e.working(result{checks: checks, speed: sp, speedMeasured: measured}) {
					e.logf("Качество упало (%d из %d), подбираю заново", countOK(checks), len(checks))
					break watch
				}
				if err := e.b.Recheck(); err != nil {
					e.logf("Обход перестал применяться: %v", err)
					break watch
				}
			}
		}
		tick.Stop()
		if err := disableBackend(); err != nil {
			e.set(State{Phase: PhaseError, Checks: checks,
				Message: "Не удалось восстановить системные настройки прокси: " + err.Error()})
			return
		}
		kill(cmd)
		cache = ""
		clearCache()
		if !e.sleep(time.Second) {
			e.set(State{Phase: PhaseOff})
			return
		}
	}
}

func (e *Engine) choose(cached string, all []Strategy) (Strategy, []Check, bool) {
	list := make([]Strategy, len(all))
	copy(list, all)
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
		e.set(State{Phase: PhaseSearching, Progress: float64(i) / float64(len(list)),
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
		if !e.sleep(1500 * time.Millisecond) {
			for _, c := range cmds {
				kill(c)
			}
			return best, bestR.checks, false
		}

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
			if cmds[j] != nil && e.SpeedURL != "" && pass(res[j].checks) {
				res[j].speed = speed(proxies[j], e.SpeedURL)
				res[j].speedMeasured = true
			}
		}
		for _, c := range cmds {
			kill(c)
		}
		if !e.sleep(500 * time.Millisecond) {
			return best, bestR.checks, false
		}

		for j, s := range batch {
			if cmds[j] == nil {
				continue
			}
			r := res[j]
			sp := ""
			if r.speed > 0 {
				sp = fmt.Sprintf(", %.0f КБ/с", r.speed/1024)
			}
			gate := ""
			if e.SpeedURL != "" && pass(r.checks) && r.speed < e.MinSpeed*1024 {
				gate = fmt.Sprintf(" (медленнее порога %.0f КБ/с)", e.MinSpeed)
			}
			e.logf("%s: %d/%d%s%s %s", s.Name, countOK(r.checks), len(r.checks), sp, gate,
				describeFails(r.checks))
			if e.working(r) {
				return s, r.checks, true
			}
			if !haveBest || better(r, bestR) {
				best, bestR, haveBest = s, r, true
			}
		}
	}
	return best, bestR.checks, false
}

// better сравнивает два частичных результата: больше критичных, затем больше
// всего, затем быстрее.
func better(a, b result) bool {
	ac, bc := countCriticalOK(a.checks), countCriticalOK(b.checks)
	if ac != bc {
		return ac > bc
	}
	if ao, bo := countOK(a.checks), countOK(b.checks); ao != bo {
		return ao > bo
	}
	return a.speed > b.speed
}

// probe проверяет все цели. proxy == nil - прямое соединение.
func probe(proxy *url.URL) []Check {
	return probeWith(newClient(proxy, probeTimeout))
}

// probeWith отделяет проверку целей от создания клиента: тесты подставляют
// свой клиент и свои цели, чтобы не зависеть от сети.
func probeWith(client *http.Client) []Check {
	checks := make([]Check, len(targets)+1)
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(i int, t target) {
			defer wg.Done()
			var err error
			if t.WebSocket {
				err = checkWebSocket(client, t.URL)
			} else {
				err = checkTarget(client, t)
			}
			checks[i] = Check{Name: t.Label, OK: err == nil, Err: classify(err), Critical: t.Critical}
		}(i, t)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		err := gvCheck(client)
		checks[len(targets)] = Check{Name: "YouTube (видео)", OK: err == nil,
			Err: classify(err), Critical: true}
	}()
	wg.Wait()
	return sortChecks(checks)
}

// checkTarget проверяет одну цель: соединение, код ответа и, если задан,
// признак настоящей страницы.
func checkTarget(client *http.Client, t target) error {
	req, err := http.NewRequest("GET", t.URL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (goob)")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// Заглушки провайдера и «заблокировано» отдают 403/451 или редирект на
	// страницу-предупреждение. Раньше любой ответ считался успехом.
	if resp.StatusCode == http.StatusNotFound && t.NotFoundContentType != "" &&
		strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), strings.ToLower(t.NotFoundContentType)) {
		// YouTube's missing-thumbnail response is a real placeholder JPEG even
		// though its status is 404. Require the JPEG magic bytes as well, so a
		// provider's HTML/block page with a forged image content type is rejected.
		var signature [3]byte
		if _, err := io.ReadFull(resp.Body, signature[:]); err == nil &&
			signature == [3]byte{0xff, 0xd8, 0xff} {
			return nil
		}
		return errors.New("HTTP 404: ответ не является JPEG-заглушкой CDN")
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if t.Marker != "" {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		if !strings.Contains(string(body), t.Marker) {
			return fmt.Errorf("страница-заглушка (нет %q)", t.Marker)
		}
	}
	return nil
}

// checkWebSocket performs the protocol upgrade used by Discord Gateway.
// A plain GET / on gateway.discord.gg legitimately returns 404 and is not a
// gateway health check; a valid 101 + Sec-WebSocket-Accept proves the endpoint
// accepts the WebSocket handshake.
func checkWebSocket(client *http.Client, rawURL string) error {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return fmt.Errorf("не удалось создать WebSocket nonce: %w", err)
	}
	key := base64.StdEncoding.EncodeToString(nonce[:])
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", key)

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusSwitchingProtocols {
		return fmt.Errorf("HTTP %d (WebSocket upgrade не принят)", resp.StatusCode)
	}
	if !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") ||
		!hasHeaderToken(resp.Header.Get("Connection"), "upgrade") {
		return errors.New("неверные заголовки WebSocket")
	}
	want := websocketAccept(key)
	if resp.Header.Get("Sec-WebSocket-Accept") != want {
		return errors.New("неверный Sec-WebSocket-Accept")
	}
	return nil
}

func websocketAccept(key string) string {
	const guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	sum := sha1.Sum([]byte(key + guid))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func hasHeaderToken(value, want string) bool {
	for _, token := range strings.Split(value, ",") {
		if strings.EqualFold(strings.TrimSpace(token), want) {
			return true
		}
	}
	return false
}

// classify переводит ошибку соединения в понятную причину.
func classify(err error) string {
	if err == nil {
		return ""
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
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
	case strings.Contains(m, "no such host"), strings.Contains(m, "lookup"), strings.HasPrefix(m, "DNS:"):
		return "DNS"
	case strings.Contains(m, "tls"), strings.Contains(m, "certificate"):
		return "ошибка TLS"
	case strings.Contains(m, "заглушка"):
		return "страница-заглушка"
	case strings.HasPrefix(m, "HTTP 4"), strings.HasPrefix(m, "HTTP 5"):
		return m
	}
	if i := strings.Index(m, ": "); i >= 0 && i+2 < len(m) {
		m = m[i+2:]
	}
	return truncate(m, 60)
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

// gvCheck берёт реальный кэш-сервер YouTube у redirector и проверяет TLS до него.
func gvCheck(client *http.Client) error {
	resp, err := client.Get("https://redirector.googlevideo.com/report_mapping?di=no")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("redirector HTTP %d", resp.StatusCode)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var host string
	for _, f := range strings.Fields(string(body)) {
		if strings.HasSuffix(f, ".googlevideo.com") {
			host = f
			break
		}
	}
	if host == "" {
		// Раньше здесь возвращался nil, и проверка «YouTube (видео)»
		// засчитывалась без единого обращения к googlevideo.
		return errors.New("список серверов не получен")
	}
	r2, err := client.Get("https://" + host + "/generate_204")
	if err != nil {
		return err
	}
	defer r2.Body.Close()
	if r2.StatusCode < http.StatusOK || r2.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("googlevideo HTTP %d", r2.StatusCode)
	}
	return nil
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

// sortChecks ставит критичные сервисы первыми, чтобы в интерфейсе
// самое важное было сверху.
func sortChecks(cs []Check) []Check {
	out := make([]Check, len(cs))
	copy(out, cs)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Critical && !out[j].Critical })
	return out
}
