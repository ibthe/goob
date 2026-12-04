package main

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestParseProxyAuthority(t *testing.T) {
	tests := []struct {
		name        string
		authority   string
		defaultPort string
		wantHost    string
		wantPort    int
		wantErr     bool
	}{
		{"explicit port", "example.com:8443", "443", "example.com", 8443, false},
		{"default port", "example.com", "443", "example.com", 443, false},
		{"IPv6", "[2001:db8::1]:443", "80", "2001:db8::1", 443, false},
		{"zero port", "example.com:0", "443", "", 0, true},
		{"userinfo", "user@example.com:443", "443", "", 0, true},
		{"empty host", ":443", "443", "", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			host, port, err := parseProxyAuthority(tt.authority, tt.defaultPort)
			if (err != nil) != tt.wantErr {
				t.Fatalf("parseProxyAuthority error = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil && (host != tt.wantHost || port != tt.wantPort) {
				t.Fatalf("parseProxyAuthority = %q:%d, want %q:%d", host, port, tt.wantHost, tt.wantPort)
			}
		})
	}
}

func TestReadHTTPProxyRequestPreservesTunnelBytes(t *testing.T) {
	const payload = "CLIENTHELLO"
	wire := "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n" + payload
	req, reader, err := readHTTPProxyRequest(bufio.NewReader(strings.NewReader(wire)))
	if err != nil {
		t.Fatal(err)
	}
	if req.Method != http.MethodConnect || req.Host != "example.com:443" {
		t.Fatalf("parsed request = method %q host %q", req.Method, req.Host)
	}
	got, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != payload {
		t.Fatalf("buffered tunnel bytes = %q, want %q", got, payload)
	}
}

func startTestSOCKS(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveTestSOCKS(c)
		}
	}()
	return ln.Addr().String()
}

func serveTestSOCKS(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))

	var greeting [2]byte
	if _, err := io.ReadFull(c, greeting[:]); err != nil || greeting[0] != 5 {
		return
	}
	methods := make([]byte, greeting[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}

	var request [4]byte
	if _, err := io.ReadFull(c, request[:]); err != nil || request[0] != 5 || request[1] != 1 {
		return
	}
	var host string
	switch request[3] {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 3:
		var size [1]byte
		if _, err := io.ReadFull(c, size[:]); err != nil {
			return
		}
		b := make([]byte, size[0])
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = string(b)
	default:
		_, _ = c.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	var portBytes [2]byte
	if _, err := io.ReadFull(c, portBytes[:]); err != nil {
		return
	}
	port := int(portBytes[0])<<8 | int(portBytes[1])
	up, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 3*time.Second)
	if err != nil {
		_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	_ = up.SetDeadline(time.Time{})

	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, c); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
	<-done
	_ = c.Close()
	_ = up.Close()
	<-done
}

func TestSOCKSFrontRoundTrip(t *testing.T) {
	origin, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()

	serverDone := make(chan error, 1)
	go func() {
		conn, err := origin.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		request := make([]byte, 4)
		if _, err := io.ReadFull(conn, request); err != nil {
			serverDone <- err
			return
		}
		if string(request) != "ping" {
			serverDone <- fmt.Errorf("origin got %q, want ping", request)
			return
		}
		_, err = conn.Write([]byte("pong"))
		serverDone <- err
	}()

	front, err := startFront("127.0.0.1:0", startTestSOCKS(t))
	if err != nil {
		t.Fatal(err)
	}
	defer front.stop()

	client, err := net.DialTimeout("tcp", front.ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := client.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var methodReply [2]byte
	if _, err := io.ReadFull(client, methodReply[:]); err != nil {
		t.Fatal(err)
	}
	if methodReply != [2]byte{5, 0} {
		t.Fatalf("SOCKS method reply = %v, want [5 0]", methodReply)
	}

	host, portText, err := net.SplitHostPort(origin.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ip := net.ParseIP(host).To4()
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	request := []byte{5, 1, 0, 1, ip[0], ip[1], ip[2], ip[3], byte(port >> 8), byte(port)}
	if _, err := client.Write(request); err != nil {
		t.Fatal(err)
	}
	var connectReply [10]byte
	if _, err := io.ReadFull(client, connectReply[:]); err != nil {
		t.Fatal(err)
	}
	if connectReply[0] != 5 || connectReply[1] != 0 {
		t.Fatalf("SOCKS connect reply = %v, want success", connectReply)
	}

	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 4)
	if _, err := io.ReadFull(client, response); err != nil {
		t.Fatal(err)
	}
	if string(response) != "pong" {
		t.Fatalf("SOCKS tunnel returned %q, want pong", response)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

func TestHTTPForwardProxyRoundTrip(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() != "/hello?q=1" {
			http.Error(w, "wrong request target: "+r.URL.RequestURI(), http.StatusBadRequest)
			return
		}
		_, _ = fmt.Fprint(w, "origin-form-ok")
	}))
	defer server.Close()

	front, err := startFront("127.0.0.1:0", startTestSOCKS(t))
	if err != nil {
		t.Fatal(err)
	}
	defer front.stop()

	proxyURL := &url.URL{Scheme: "http", Host: front.ln.Addr().String()}
	client := newClient(proxyURL, 5*time.Second)
	resp, err := client.Get(server.URL + "/hello?q=1")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != "origin-form-ok" {
		t.Fatalf("HTTP proxy response = %d %q", resp.StatusCode, body)
	}
}

func TestHTTPSConnectProxyRoundTrip(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "connect-tunnel-ok")
	}))
	defer server.Close()

	front, err := startFront("127.0.0.1:0", startTestSOCKS(t))
	if err != nil {
		t.Fatal(err)
	}
	defer front.stop()

	proxyURL := &url.URL{Scheme: "http", Host: front.ln.Addr().String()}
	transport := &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // httptest certificate only
	}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	resp, err := client.Get(server.URL + "/secure")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != "connect-tunnel-ok" {
		t.Fatalf("HTTPS CONNECT response = %d %q", resp.StatusCode, body)
	}
}
