package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Журнал пишется ещё и в файл: без него сообщение «не работает» невозможно
// разобрать, потому что всё живёт в памяти до выхода из программы.

const (
	logMaxBytes  = 512 << 10
	logMaxFiles  = 3
	logKeepLines = 400
)

type fileLog struct {
	mu   sync.Mutex
	path string
	f    *os.File
	size int64
}

var logger = &fileLog{}

func openLog() string {
	d, err := configDir()
	if err != nil {
		return ""
	}
	dir := filepath.Join(d, "logs")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return ""
	}
	p := filepath.Join(dir, "goob.log")
	rotateLog(p)
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return ""
	}
	st, _ := f.Stat()
	var size int64
	if st != nil {
		size = st.Size()
	}
	logger.mu.Lock()
	logger.path, logger.f, logger.size = p, f, size
	logger.mu.Unlock()
	return p
}

// rotateLog сдвигает goob.log.N, чтобы файл не рос бесконечно.
func rotateLog(p string) {
	st, err := os.Stat(p)
	if err != nil || st.Size() < logMaxBytes {
		return
	}
	for i := logMaxFiles - 1; i >= 1; i-- {
		_ = os.Rename(backupName(p, i), backupName(p, i+1))
	}
	_ = os.Rename(p, backupName(p, 1))
}

func backupName(p string, i int) string {
	return p + "." + strconv.Itoa(i)
}

func (l *fileLog) write(line string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return
	}
	n, _ := l.f.WriteString(line + "\n")
	l.size += int64(n)
	if l.size >= logMaxBytes {
		_ = l.f.Close()
		l.f = nil
		rotateLog(l.path)
		if f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
			l.f, l.size = f, 0
		}
	}
}

func closeLog() {
	logger.mu.Lock()
	defer logger.mu.Unlock()
	if logger.f != nil {
		_ = logger.f.Close()
		logger.f = nil
	}
}

// logPath возвращает путь к журналу ("" если писать некуда).
func logPath() string {
	logger.mu.Lock()
	defer logger.mu.Unlock()
	return logger.path
}

// tailLog отдаёт последние n строк файла - для кнопки «скопировать журнал».
func tailLog(n int) string {
	p := logPath()
	if p == "" {
		return ""
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

func stamp() string { return time.Now().Format("15:04:05  ") }
