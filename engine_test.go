package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCountOK(t *testing.T) {
	cs := []Check{{OK: true}, {OK: false}, {OK: true}}
	if got := countOK(cs); got != 2 {
		t.Fatalf("countOK = %d, want 2", got)
	}
}

func TestCountCriticalOK(t *testing.T) {
	cs := []Check{
		{OK: true, Critical: true},
		{OK: true, Critical: false},
		{OK: false, Critical: true},
	}
	if got := countCriticalOK(cs); got != 1 {
		t.Fatalf("countCriticalOK = %d, want 1", got)
	}
	if got := countCritical(cs); got != 2 {
		t.Fatalf("countCritical = %d, want 2", got)
	}
}

func TestPassRequiresAllCritical(t *testing.T) {
	// Восемь сервисов открылись, но критичный YouTube - нет: не рабочий обход.
	cs := []Check{
		{Name: "YouTube", OK: false, Critical: true},
		{Name: "gateway", OK: true, Critical: true},
		{Name: "a", OK: true}, {Name: "b", OK: true},
		{Name: "c", OK: true}, {Name: "d", OK: true},
		{Name: "e", OK: true}, {Name: "f", OK: true},
	}
	if pass(cs) {
		t.Fatal("pass = true, ожидалось false: критичный сервис не открылся")
	}
}

func TestPassAllowsOptionalLoss(t *testing.T) {
	cs := []Check{
		{Name: "YouTube", OK: true, Critical: true},
		{Name: "gateway", OK: true, Critical: true},
		{Name: "instagram", OK: false},
		{Name: "x", OK: false},
	}
	if !pass(cs) {
		t.Fatal("pass = false, ожидалось true: критичные открылись, остальных половина")
	}
}

type strErr string

func (e strErr) Error() string { return string(e) }

func errString(s string) error { return strErr(s) }

func TestPassRejectsEmpty(t *testing.T) {
	if pass(nil) {
		t.Fatal("пустой результат не может считаться рабочим")
	}
}

func TestWorkingSpeedGate(t *testing.T) {
	e := &Engine{SpeedURL: "https://example.com/v", MinSpeed: 500}
	cs := []Check{{OK: true, Critical: true}, {OK: true}}
	if !e.working(result{checks: cs}) {
		t.Fatal("без замера скорости стратегия должна считаться рабочей")
	}
	if e.working(result{checks: cs, speed: 100 * 1024, speedMeasured: true}) {
		t.Fatal("стратегия медленнее порога не должна считаться рабочей")
	}
	if !e.working(result{checks: cs, speed: 900 * 1024, speedMeasured: true}) {
		t.Fatal("стратегия быстрее порога должна считаться рабочей")
	}
	// Замер не удался (0 байт/с): это не повод считать стратегию рабочей.
	if e.working(result{checks: cs, speedMeasured: true}) {
		t.Fatal("нулевая скорость при включённом замере не должна проходить")
	}
}

func TestBetterPrefersCritical(t *testing.T) {
	a := result{checks: []Check{{OK: true, Critical: true}, {OK: false}, {OK: false}}}
	b := result{checks: []Check{{OK: false, Critical: true}, {OK: true}, {OK: true}}}
	if !better(a, b) {
		t.Fatal("больше критичных сервисов должно быть лучше")
	}
}

func TestClassify(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"dial tcp 1.2.3.4:443: i/o timeout", "таймаут"},
		{"read tcp: connection reset by peer", "сброс RST"},
		{"unexpected EOF", "обрыв EOF"},
		{"dial tcp: connect: connection refused", "порт закрыт"},
		{"lookup www.youtube.com: no such host", "DNS"},
		{"tls: handshake failure", "ошибка TLS"},
		{"HTTP 451", "HTTP 451"},
		{"страница-заглушка (нет \"youtube\")", "страница-заглушка"},
	}
	for _, c := range cases {
		if got := classify(errString(c.in)); got != c.want {
			t.Errorf("classify(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	if got := classify(nil); got != "" {
		t.Errorf("classify(nil) = %q, want пусто", got)
	}
}

func TestShQuote(t *testing.T) {
	cases := map[string]string{
		"Wi-Fi": "'Wi-Fi'",
		"it's":  `'it'\''s'`,
		"a b":   "'a b'",
		"":      "''",
	}
	for in, want := range cases {
		if got := shQuote(in); got != want {
			t.Errorf("shQuote(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestExpandBin(t *testing.T) {
	got := expand([]string{"--fake={bin}/x.bin", "plain", "{bin}{bin}"})
	if strings.Contains(got[0], "{bin}") || !strings.HasSuffix(got[0], "/x.bin") {
		t.Fatalf("expand не подставил {bin}: %q", got[0])
	}
	if got[1] != "plain" {
		t.Fatalf("expand испортил аргумент: %q", got[1])
	}
	if strings.Contains(got[2], "{bin}") {
		t.Fatalf("expand не подставил повтор: %q", got[2])
	}
}

func TestTruncate(t *testing.T) {
	if got := truncate("abcdef", 3); got != "abc…" {
		t.Fatalf("truncate = %q", got)
	}
	if got := truncate("ab", 3); got != "ab" {
		t.Fatalf("truncate = %q", got)
	}
}

func TestSortChecksCriticalFirst(t *testing.T) {
	in := []Check{{Name: "a"}, {Name: "b", Critical: true}, {Name: "c"}}
	out := sortChecks(in)
	if out[0].Name != "b" {
		t.Fatalf("критичный сервис должен быть первым, получено %q", out[0].Name)
	}
	if in[0].Name != "a" {
		t.Fatal("sortChecks не должен менять исходный срез")
	}
}

func TestCheckTargetStatusAndMarker(t *testing.T) {
	blocked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer blocked.Close()
	if err := checkTarget(blocked.Client(), target{URL: blocked.URL}); err == nil {
		t.Fatal("403 не должен считаться успехом")
	}

	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("Доступ ограничен провайдером"))
	}))
	defer stub.Close()
	if err := checkTarget(stub.Client(), target{URL: stub.URL, Marker: "youtube"}); err == nil {
		t.Fatal("страница-заглушка не должна считаться успехом")
	}
	if err := checkTarget(stub.Client(), target{URL: stub.URL, Marker: "провайдером"}); err != nil {
		t.Fatalf("настоящая страница должна проходить: %v", err)
	}
}

func TestProbeWithSortsCriticalFirst(t *testing.T) {
	// Свой клиент на заглушку: тест не должен зависеть от сети в CI.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	cs := probeWith(srv.Client())
	if len(cs) != len(targets)+1 {
		t.Fatalf("probe вернул %d проверок, ожидалось %d", len(cs), len(targets)+1)
	}
	seenOptional := false
	for _, c := range cs {
		if !c.Critical {
			seenOptional = true
		} else if seenOptional {
			t.Fatalf("критичная проверка %q идёт после необязательной", c.Name)
		}
	}
}

func TestCheckTargetAllowsOnlyKnownImage404(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/jpeg")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte{0xff, 0xd8, 0xff, 0x00})
	}))
	defer srv.Close()

	if err := checkTarget(srv.Client(), target{URL: srv.URL}); err == nil {
		t.Fatal("обычный HTTP 404 не должен считаться успехом")
	}
	if err := checkTarget(srv.Client(), target{URL: srv.URL, NotFoundContentType: "image/"}); err != nil {
		t.Fatalf("ожидаемый 404 image/* должен подтверждать доступность CDN: %v", err)
	}
	fakeImage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/jpeg")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("HTML provider block page"))
	}))
	defer fakeImage.Close()
	if err := checkTarget(fakeImage.Client(), target{URL: fakeImage.URL, NotFoundContentType: "image/jpeg"}); err == nil {
		t.Fatal("404 с image/jpeg, но HTML-телом не должен считаться доступностью CDN")
	}
}

func TestCheckWebSocketHandshake(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
			!hasHeaderToken(r.Header.Get("Connection"), "upgrade") ||
			r.Header.Get("Sec-WebSocket-Version") != "13" {
			http.Error(w, "upgrade required", http.StatusBadRequest)
			return
		}
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "hijacking unavailable", http.StatusInternalServerError)
			return
		}
		conn, rw, err := hijacker.Hijack()
		if err != nil {
			return
		}
		_, _ = fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", websocketAccept(r.Header.Get("Sec-WebSocket-Key")))
		_ = rw.Flush()
		_ = conn.Close()
	}))
	defer srv.Close()

	client := srv.Client()
	if err := checkWebSocket(client, srv.URL); err != nil {
		t.Fatalf("валидный WebSocket handshake должен проходить: %v", err)
	}
}

func TestParseProxy(t *testing.T) {
	out := "Enabled: Yes\nServer: 127.0.0.1\nPort: 1079\nAuthenticated Proxy Enabled: 0\n"
	got := parseProxy(out)
	if !got.enabled || got.server != "127.0.0.1" || got.port != "1079" {
		t.Fatalf("parseProxy = %+v", got)
	}
	off := parseProxy("Enabled: No\nServer: \nPort: 0\n")
	if off.enabled {
		t.Fatalf("выключенный прокси распознан как включённый: %+v", off)
	}
}

func TestPointsToUs(t *testing.T) {
	cases := []struct {
		in   proxyTuple
		want bool
	}{
		{proxyTuple{enabled: true, server: "127.0.0.1", port: "1079"}, true},
		{proxyTuple{enabled: true, server: "127.0.0.1", port: "1080"}, true},
		{proxyTuple{enabled: false, server: "127.0.0.1", port: "1079"}, false},
		// Пустой сервер - это «сервер не задан», а не «наш прокси».
		{proxyTuple{enabled: true, server: "", port: "1079"}, false},
		{proxyTuple{enabled: true, server: "10.0.0.1", port: "1079"}, false},
		{proxyTuple{enabled: true, server: "127.0.0.1", port: "3128"}, false},
	}
	for _, c := range cases {
		if got := pointsToUs(c.in); got != c.want {
			t.Errorf("pointsToUs(%+v) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestMissingProxyKinds(t *testing.T) {
	allOn := proxyState{
		service: "Wi-Fi",
		socks:   proxyTuple{enabled: true, server: macHost, port: macFront},
		web:     proxyTuple{enabled: true, server: macHost, port: macFront},
		secure:  proxyTuple{enabled: true, server: macHost, port: macFront},
	}
	if got := missingProxyKinds(allOn); len(got) != 0 {
		t.Fatalf("все прокси включены, missingProxyKinds = %v", got)
	}

	partial := allOn
	partial.web = proxyTuple{}
	partial.secure = proxyTuple{}
	got := missingProxyKinds(partial)
	if strings.Join(got, ",") != "HTTP,HTTPS" {
		t.Fatalf("при включённом только SOCKS ожидалось HTTP,HTTPS; получено %v", got)
	}

	none := proxyState{service: "Wi-Fi"}
	got = missingProxyKinds(none)
	if strings.Join(got, ",") != "SOCKS,HTTP,HTTPS" {
		t.Fatalf("без прокси ожидались все три типа; получено %v", got)
	}
}

func TestProxyCmdsRestoresPreviousState(t *testing.T) {
	st := []proxyState{{
		service: "Wi-Fi",
		socks:   proxyTuple{},
		web:     proxyTuple{enabled: true, server: "proxy.corp", port: "3128"},
		secure:  proxyTuple{},
	}}
	on := proxyCmds(st, true)
	off := proxyCmds(st, false)

	find := func(cmds [][]string, want string) bool {
		for _, c := range cmds {
			if strings.Join(c, " ") == want {
				return true
			}
		}
		return false
	}
	if !find(on, "networksetup -setwebproxy Wi-Fi "+macHost+" "+macFront) {
		t.Errorf("при включении HTTP-прокси не выставлен: %v", on)
	}
	if !find(off, "networksetup -setwebproxy Wi-Fi proxy.corp 3128") {
		t.Errorf("прежний HTTP-прокси не восстановлен: %v", off)
	}
	if !find(off, "networksetup -setsocksfirewallproxystate Wi-Fi off") {
		t.Errorf("свой SOCKS-прокси не выключен: %v", off)
	}
}
