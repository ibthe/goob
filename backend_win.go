//go:build windows

package main

import (
	"errors"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// ---------- Windows: winws (zapret) через WinDivert ----------

type winBackend struct{}

// Порты голосовых/медиа-подключений Discord. Диапазон 19294-19344 - это
// IP Discovery / STUN, без него правило discord,stun бесполезно: WinDivert
// просто не отдаёт эти пакеты в winws.
const winDiscordPorts = "19294-19344,50000-50099"

// UDP: QUIC (YouTube и др.) и голос Discord/STUN. Применяется ко всем стратегиям.
var winUDP = []string{
	"--filter-udp=443", "--dpi-desync=fake", "--dpi-desync-repeats=6",
	"--dpi-desync-fake-quic={bin}/quic_initial_www_google_com.bin", "--new",
	"--filter-udp=" + winDiscordPorts, "--filter-l7=discord,stun",
	"--dpi-desync=fake", "--dpi-desync-repeats=2", "--new",
}

func (winBackend) Name() string { return "zapret (winws)" }

func (winBackend) ProxyAddr() string { return "" }

// winFiles - то, без чего winws не работает: сам движок, драйвер и payload-ы,
// на которые ссылаются стратегии ({bin} = папка с goob.exe). winws падает при
// загрузке отсутствующего файла, поэтому проверяем до запуска и говорим
// по-человечески.
var winFiles = []string{
	"winws.exe", "WinDivert.dll", "WinDivert64.sys", "cygwin1.dll",
	"tls_clienthello_www_google_com.bin",
	"quic_initial_www_google_com.bin",
	"stun.bin",
	"discord-ip-discovery-with-port.bin",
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

func (winBackend) missing() error {
	var miss []string
	for _, f := range winFiles {
		if _, err := os.Stat(filepath.Join(binDir(), f)); err != nil {
			miss = append(miss, f)
		}
	}
	if len(miss) == 0 {
		return nil
	}
	list := strings.Join(miss, ", ")
	if len(engineFiles()) == 0 {
		return errors.New("рядом с программой нет " + list +
			": распакуйте архив goob целиком, не копируйте один goob.exe")
	}
	msg := "из папки движка (" + binDir() + ") пропали " + list
	if err := engineProblem(); err != nil {
		msg += ". Распаковка не удалась: " + err.Error()
	}
	return errors.New(msg + ". Обычно это работа антивируса: добавьте папку " +
		filepath.Dir(binDir()) + " в исключения и запустите goob снова")
}

func (winBackend) Start(s Strategy, _ int) (*exec.Cmd, *url.URL, error) {
	if err := (winBackend{}).missing(); err != nil {
		return nil, nil, err
	}
	exe := filepath.Join(binDir(), "winws.exe")
	args := []string{"--wf-tcp=80,443", "--wf-udp=443," + winDiscordPorts}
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

// Enable для zapret ничего не делает: WinDivert перехватывает трафик,
// как только процесс запущен.
func (winBackend) Enable() error { return nil }

func (winBackend) Disable() error { return nil }

// Recheck проверяет, что winws всё ещё работает. Если драйвер не загрузился
// или процесс убит антивирусом, стратегия на самом деле не действует.
func (winBackend) Recheck() error {
	n := 0
	live.Lock()
	for _, p := range live.m {
		if p.alive() {
			n++
		}
	}
	live.Unlock()
	if n == 0 {
		return errors.New("процесс winws не работает: обход не применяется")
	}
	return nil
}

// Cleanup снимает «залипший» WinDivert от нашего же прошлого запуска.
// Чужие процессы winws (например, установленный службой zapret) не трогаем.
func (winBackend) Cleanup() {
	killAll()
}
