package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------- DNS через DoH ----------
// Провайдеры подменяют DNS-ответы для заблокированных сайтов, и тогда обход DPI
// бесполезен: имя не превращается в адрес. Поэтому имена разрешаем сами по DoH.
// Серверы указаны по IP, значит имя для запроса к ним не нужно.

var dohServers = []string{
	"https://1.1.1.1/dns-query",
	"https://8.8.8.8/resolve",
	"https://1.0.0.1/dns-query",
	"https://8.8.4.4/resolve",
}

const (
	dnsCacheMax  = 4096
	dnsTTL       = 10 * time.Minute
	dohDownTTL   = 2 * time.Minute
	dohRacetime  = 2500 * time.Millisecond
	probeTimeout = 8 * time.Second
)

type dnsEntry struct {
	ips []string
	exp time.Time
}

var (
	dnsMu      sync.Mutex
	dnsCache   = map[string]dnsEntry{}
	dohBlocked = map[string]time.Time{} // ключ: через какой прокси ходили ("" = напрямую)
)

func dohClientFor(proxyAddr string) *http.Client {
	tr := &http.Transport{
		DisableKeepAlives: true,
		// Прокси-URL не нужен: соединение делаем сами, чтобы не зависеть
		// от того, умеет ли транспорт в SOCKS5.
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			h, p, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			port, _ := strconv.Atoi(p)
			if proxyAddr == "" {
				var d net.Dialer
				return d.DialContext(ctx, network, addr)
			}
			return socksConnect(ctx, proxyAddr, h, port) // h всегда IP, рекурсии нет
		},
	}
	return &http.Client{Timeout: dohRacetime, Transport: tr}
}

func dohLookup(ctx context.Context, client *http.Client, server, name string) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET",
		server+"?name="+url.QueryEscape(name)+"&type=A", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var r struct {
		Answer []struct {
			Type int    `json:"type"`
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r); err != nil {
		return nil, err
	}
	var ips []string
	for _, a := range r.Answer {
		if a.Type == 1 && net.ParseIP(a.Data) != nil {
			ips = append(ips, a.Data)
		}
	}
	if len(ips) == 0 {
		return nil, errors.New("пустой ответ DoH")
	}
	return ips, nil
}

// dohRace спрашивает все DoH-серверы одновременно и берёт первый ответ.
// Раньше серверы перебирались последовательно, по 3 секунды на каждый:
// при частично заблокированном DoH любая проверка упиралась в таймаут,
// и стратегии «не находились» по причинам, не связанным с обходом.
func dohRace(ctx context.Context, proxyAddr, name string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, dohRacetime)
	defer cancel()
	client := dohClientFor(proxyAddr)
	type res struct {
		ips []string
		err error
	}
	ch := make(chan res, len(dohServers))
	for _, s := range dohServers {
		go func(server string) {
			ips, err := dohLookup(ctx, client, server, name)
			ch <- res{ips, err}
		}(s)
	}
	var lastErr error
	for range dohServers {
		r := <-ch
		if r.err == nil {
			return r.ips, nil
		}
		lastErr = r.err
	}
	if lastErr == nil {
		lastErr = errors.New("нет ответа")
	}
	return nil, lastErr
}

func preferV4(ips []string) []string {
	sort.SliceStable(ips, func(i, j int) bool {
		a, b := net.ParseIP(ips[i]), net.ParseIP(ips[j])
		return a != nil && a.To4() != nil && (b == nil || b.To4() == nil)
	})
	return ips
}

// resolveHost: IP возвращает как есть. Имя: кэш, затем DoH напрямую, затем DoH
// через прокси обхода (если задан), затем системный DNS.
func resolveHost(ctx context.Context, host, proxyAddr string) ([]string, error) {
	if net.ParseIP(host) != nil {
		return []string{host}, nil
	}
	key := strings.ToLower(host)
	dnsMu.Lock()
	if e, ok := dnsCache[key]; ok && time.Now().Before(e.exp) {
		dnsMu.Unlock()
		return e.ips, nil
	}
	dnsMu.Unlock()

	store := func(ips []string) []string {
		ips = preferV4(ips)
		dnsMu.Lock()
		if len(dnsCache) >= dnsCacheMax {
			// Простая чистка: выкидываем всё истёкшее, а если места нет -
			// любую запись. Кэш живёт в памяти и не должен расти бесконечно.
			now := time.Now()
			for k, v := range dnsCache {
				if now.After(v.exp) {
					delete(dnsCache, k)
				}
			}
			for k := range dnsCache {
				if len(dnsCache) < dnsCacheMax {
					break
				}
				delete(dnsCache, k)
			}
		}
		dnsCache[key] = dnsEntry{ips, time.Now().Add(dnsTTL)}
		dnsMu.Unlock()
		return ips
	}
	vias := []string{""}
	if proxyAddr != "" {
		vias = append(vias, proxyAddr)
	}
	var lastErr error
	for _, via := range vias {
		dnsMu.Lock()
		skip := time.Now().Before(dohBlocked[via])
		dnsMu.Unlock()
		if skip {
			continue
		}
		ips, err := dohRace(ctx, via, key)
		if err == nil {
			return store(ips), nil
		}
		lastErr = err
		dnsMu.Lock()
		dohBlocked[via] = time.Now().Add(dohDownTTL)
		dnsMu.Unlock()
	}
	ips, err := net.DefaultResolver.LookupHost(ctx, host)
	if err == nil && len(ips) > 0 {
		return store(ips), nil
	}
	if lastErr == nil {
		if err != nil {
			lastErr = err
		} else {
			lastErr = errors.New("имя не разрешилось")
		}
	}
	return nil, fmt.Errorf("DNS: %v", lastErr)
}

func dnsReport() string {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	type pair struct {
		ips []string
		err error
	}
	sysCh, dohCh := make(chan pair, 1), make(chan pair, 1)
	go func() {
		ips, err := net.DefaultResolver.LookupHost(ctx, "www.youtube.com")
		sysCh <- pair{ips, err}
	}()
	go func() {
		ips, err := dohRace(ctx, "", "www.youtube.com")
		dohCh <- pair{ips, err}
	}()
	part := func(p pair) string {
		if p.err != nil {
			return "ошибка (" + classify(p.err) + ")"
		}
		return strings.Join(p.ips[:min(2, len(p.ips))], ", ")
	}
	sys, doh := <-sysCh, <-dohCh
	return "DNS для youtube.com: системный → " + part(sys) + "; DoH → " + part(doh)
}

// ---------- SOCKS5 ----------

func socksErr(code byte) error {
	names := map[byte]string{
		1: "общий сбой", 2: "запрещено", 3: "сеть недоступна", 4: "узел недоступен",
		5: "отказ в соединении", 6: "TTL истёк", 7: "команда не поддерживается", 8: "адрес не поддерживается",
	}
	if n, ok := names[code]; ok {
		return errors.New("SOCKS: " + n)
	}
	return fmt.Errorf("SOCKS: код %d", code)
}

// socksConnect открывает соединение через SOCKS5-прокси. host: IP или имя.
func socksConnect(ctx context.Context, proxyAddr, host string, port int) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}
	fail := func(err error) (net.Conn, error) {
		_ = conn.Close()
		return nil, err
	}
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return fail(err)
	}
	var rep [2]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil {
		return fail(err)
	}
	if rep[0] != 5 || rep[1] != 0 {
		return fail(errors.New("SOCKS: метод не принят"))
	}
	req := []byte{5, 1, 0}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, 1)
			req = append(req, v4...)
		} else {
			req = append(req, 4)
			req = append(req, ip.To16()...)
		}
	} else {
		// Имена уходят в прокси, только если их не удалось разрешить самим.
		if len(host) > 255 {
			return fail(errors.New("SOCKS: слишком длинное имя"))
		}
		req = append(req, 3, byte(len(host)))
		req = append(req, host...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := conn.Write(req); err != nil {
		return fail(err)
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return fail(err)
	}
	if hdr[0] != 5 {
		return fail(errors.New("SOCKS: неверная версия в ответе"))
	}
	if hdr[1] != 0 {
		return fail(socksErr(hdr[1]))
	}
	var skip int64
	switch hdr[3] {
	case 1:
		skip = 4 + 2
	case 4:
		skip = 16 + 2
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return fail(err)
		}
		skip = int64(l[0]) + 2
	default:
		return fail(errors.New("SOCKS: неизвестный тип адреса"))
	}
	if _, err := io.CopyN(io.Discard, conn, skip); err != nil {
		return fail(err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// newHTTPClient: HTTP-клиент, который сам разрешает имена по DoH и, если задан
// proxyAddr, ходит через SOCKS5 уже по IP.
func newHTTPClient(proxyAddr string, timeout time.Duration) *http.Client {
	tr := &http.Transport{DisableKeepAlives: true}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, ps, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		port, _ := strconv.Atoi(ps)
		ips, err := resolveHost(ctx, host, proxyAddr)
		if err != nil {
			return nil, err
		}
		var lastErr error
		for i, ip := range ips {
			if i >= 2 {
				break
			}
			cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
			var c net.Conn
			if proxyAddr != "" {
				c, err = socksConnect(cctx, proxyAddr, ip, port)
			} else {
				var d net.Dialer
				c, err = d.DialContext(cctx, network, net.JoinHostPort(ip, ps))
			}
			cancel()
			if err == nil {
				return c, nil
			}
			lastErr = err
		}
		if lastErr == nil {
			lastErr = errors.New("нет адресов для " + host)
		}
		return nil, lastErr
	}
	return &http.Client{Transport: tr, Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func newClient(proxy *url.URL, timeout time.Duration) *http.Client {
	if proxy == nil {
		return newHTTPClient("", timeout)
	}
	if strings.EqualFold(proxy.Scheme, "http") {
		// Validate the actual macOS system-proxy protocol (HTTP CONNECT /
		// absolute-form), not only ciadpi's private SOCKS listener.
		tr := &http.Transport{
			Proxy:                 http.ProxyURL(proxy),
			DialContext:           (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext,
			TLSHandshakeTimeout:   min(timeout, 8*time.Second),
			ResponseHeaderTimeout: timeout,
			ExpectContinueTimeout: time.Second,
		}
		return &http.Client{Transport: tr, Timeout: timeout}
	}
	return newHTTPClient(proxy.Host, timeout)
}

// portListening - быстрая проверка, что на localhost:port кто-то слушает.
func portListening(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// ---------- Локальный SOCKS5 с правильным DNS перед ciadpi ----------
// Приложения отправляют имя сайта системному прокси, а этот прокси сам превращает
// его в адрес по DoH и передаёт ciadpi уже IP.

type frontServer struct {
	ln       net.Listener
	upstream string
	mu       sync.Mutex
	conns    map[net.Conn]struct{}
	closed   bool
}

func startFront(listen, upstream string) (*frontServer, error) {
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return nil, err
	}
	f := &frontServer{ln: ln, upstream: upstream, conns: map[net.Conn]struct{}{}}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			f.track(c)
			go f.handle(c)
		}
	}()
	return f, nil
}

func (f *frontServer) track(c net.Conn) {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		_ = c.Close()
		return
	}
	f.conns[c] = struct{}{}
	f.mu.Unlock()
}

// stop закрывает слушатель и все уже установленные туннели: иначе после
// «Выключено» трафик продолжает идти через прокси, которого «нет».
func (f *frontServer) stop() {
	f.mu.Lock()
	f.closed = true
	for c := range f.conns {
		_ = c.Close()
		delete(f.conns, c)
	}
	f.mu.Unlock()
	_ = f.ln.Close()
}

func (f *frontServer) untrack(c net.Conn) {
	f.mu.Lock()
	delete(f.conns, c)
	f.mu.Unlock()
}

func (f *frontServer) handle(c net.Conn) {
	defer f.untrack(c)
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))

	br := bufio.NewReader(c)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 5 {
		f.handleSOCKS(c, br)
		return
	}
	// macOS system HTTP/HTTPS proxy settings speak HTTP, not SOCKS5.
	// Detect HTTP methods and support CONNECT as well as absolute-form requests.
	if first[0] >= 'A' && first[0] <= 'Z' {
		f.handleHTTP(c, br)
		return
	}
}

func (f *frontServer) openUpstream(ctx context.Context, host string, port int) (net.Conn, error) {
	ips, err := resolveHost(ctx, host, f.upstream)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for i, ip := range ips {
		if i >= 3 {
			break
		}
		up, err := socksConnect(ctx, f.upstream, ip, port)
		if err == nil {
			return up, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("DNS не вернул адресов")
	}
	return nil, lastErr
}

func (f *frontServer) handleSOCKS(c net.Conn, br *bufio.Reader) {
	reply := func(code byte) { _, _ = c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}) }

	var h [2]byte
	if _, err := io.ReadFull(br, h[:]); err != nil || h[0] != 5 || h[1] == 0 {
		return
	}
	methods := make([]byte, h[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	noAuth := false
	for _, method := range methods {
		if method == 0 {
			noAuth = true
			break
		}
	}
	if !noAuth {
		_, _ = c.Write([]byte{5, 0xff})
		return
	}
	_, _ = c.Write([]byte{5, 0})

	var r [4]byte
	if _, err := io.ReadFull(br, r[:]); err != nil || r[0] != 5 {
		return
	}
	if r[1] != 1 { // поддерживаем только CONNECT
		reply(7)
		return
	}
	var host string
	switch r[3] {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(br, l[:]); err != nil || l[0] == 0 {
			return
		}
		b := make([]byte, l[0])
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = string(b)
	default:
		reply(8)
		return
	}
	var pb [2]byte
	if _, err := io.ReadFull(br, pb[:]); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(pb[:]))
	if port == 0 {
		reply(1)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	up, err := f.openUpstream(ctx, host, port)
	if err != nil {
		reply(4)
		return
	}
	defer up.Close()
	reply(0)
	_ = c.SetDeadline(time.Time{})
	f.relay(c, br, up)
}

// readHTTPProxyRequest bounds the request header before handing it to net/http.
// It preserves bytes already buffered after the header (e.g. the first TLS bytes
// sent immediately after CONNECT).
func readHTTPProxyRequest(br *bufio.Reader) (*http.Request, *bufio.Reader, error) {
	var head bytes.Buffer
	for i := 0; i < 256; i++ {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, nil, err
		}
		if head.Len()+len(line) > 64<<10 {
			return nil, nil, errors.New("HTTP proxy header слишком большой")
		}
		_, _ = head.WriteString(line)
		if line == "\r\n" || line == "\n" {
			reader := bufio.NewReader(io.MultiReader(bytes.NewReader(head.Bytes()), br))
			req, err := http.ReadRequest(reader)
			return req, reader, err
		}
	}
	return nil, nil, errors.New("слишком много HTTP proxy заголовков")
}

func parseProxyAuthority(authority, defaultPort string) (string, int, error) {
	u, err := url.Parse("//" + authority)
	if err != nil || u.Hostname() == "" || u.User != nil {
		return "", 0, errors.New("неверный адрес назначения HTTP proxy")
	}
	portText := u.Port()
	if portText == "" {
		portText = defaultPort
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, errors.New("неверный порт назначения HTTP proxy")
	}
	return u.Hostname(), port, nil
}

func writeProxyError(c net.Conn, status int, message string) {
	body := message + "\n"
	_, _ = fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), len(body), body)
}

func (f *frontServer) handleHTTP(c net.Conn, br *bufio.Reader) {
	req, clientReader, err := readHTTPProxyRequest(br)
	if err != nil {
		writeProxyError(c, http.StatusBadRequest, "invalid proxy request")
		return
	}
	if req.Body != nil {
		defer req.Body.Close()
	}

	isConnect := strings.EqualFold(req.Method, http.MethodConnect)
	var host string
	var port int
	if isConnect {
		authority := req.Host
		if authority == "" && req.URL != nil {
			authority = req.URL.Host
		}
		if authority == "" {
			authority = req.RequestURI
		}
		host, port, err = parseProxyAuthority(authority, "443")
	} else {
		if req.URL == nil || (req.URL.Scheme != "" && !strings.EqualFold(req.URL.Scheme, "http")) {
			writeProxyError(c, http.StatusBadRequest, "only HTTP requests and CONNECT are supported")
			return
		}
		authority := req.URL.Host
		if authority == "" {
			authority = req.Host
		}
		host, port, err = parseProxyAuthority(authority, "80")
		if req.Host == "" {
			req.Host = authority
		}
	}
	if err != nil {
		writeProxyError(c, http.StatusBadRequest, err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	up, err := f.openUpstream(ctx, host, port)
	cancel()
	if err != nil {
		writeProxyError(c, http.StatusBadGateway, "upstream connection failed")
		return
	}
	defer up.Close()

	_ = c.SetDeadline(time.Time{})
	if isConnect {
		_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\nProxy-Agent: goob\r\n\r\n"))
		f.relay(c, clientReader, up)
		return
	}

	// Forward proxies receive absolute-form request targets. Rewrite to
	// origin-form before forwarding, and close after one request so we never
	// leave a keep-alive connection carrying proxy-form requests to an origin.
	req.RequestURI = ""
	req.URL.Scheme = ""
	req.URL.Host = ""
	req.URL.Opaque = ""
	req.Close = true
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	if strings.EqualFold(req.Header.Get("Expect"), "100-continue") {
		// The proxy itself can acknowledge this expectation because the body
		// is streamed to the already-established upstream connection.
		_, _ = c.Write([]byte("HTTP/1.1 100 Continue\r\n\r\n"))
		req.Header.Del("Expect")
	} else if req.Header.Get("Expect") != "" {
		writeProxyError(c, http.StatusExpectationFailed, "unsupported expectation")
		return
	}
	if err := req.Write(up); err != nil {
		writeProxyError(c, http.StatusBadGateway, "failed to forward HTTP request")
		return
	}
	_, _ = io.Copy(c, up)
}

func (f *frontServer) relay(c net.Conn, clientReader io.Reader, up net.Conn) {
	done := make(chan struct{}, 2)
	cp := func(dst net.Conn, reader io.Reader) {
		_, _ = io.Copy(dst, reader)
		if t, ok := dst.(*net.TCPConn); ok {
			_ = t.CloseWrite()
		}
		done <- struct{}{}
	}
	go cp(up, clientReader)
	go cp(c, up)
	<-done
	<-done
}
