//go:build windows

package main

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Движок zapret лежит прямо в goob.exe: папка engine/ заполняется при сборке
// (см. build-windows.yml). При запуске он распаковывается в
// %LocalAppData%\goob\engine-<хэш>, поэтому goob.exe работает как один файл,
// даже если его запустили из архива или скопировали отдельно.
//
//go:embed all:engine
var engineFS embed.FS

var engineMu sync.Mutex
var engineReady string
var engineSizes map[string]int64
var engineErrV error
var engineCleaned bool

// engineFiles возвращает имена встроенных файлов (без служебных).
func engineFiles() []string {
	entries, err := engineFS.ReadDir("engine")
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		names = append(names, e.Name())
	}
	return names
}

func engineHash(names []string) string {
	h := sha256.New()
	for _, n := range names {
		data, err := engineFS.ReadFile("engine/" + n)
		if err != nil {
			continue
		}
		h.Write([]byte(n))
		h.Write(data)
	}
	return hex.EncodeToString(h.Sum(nil))[:12]
}

// engineIntact проверяет, что распакованные файлы на месте: антивирус мог
// удалить драйвер или winws.exe уже после распаковки.
func engineIntact() bool {
	for n, size := range engineSizes {
		st, err := os.Stat(filepath.Join(engineReady, n))
		if err != nil || st.Size() != size {
			return false
		}
	}
	return true
}

// engineDir распаковывает встроенный движок (если нужно) и возвращает папку.
// Пустая строка: в сборку ничего не встроено, тогда файлы ищутся рядом с goob.exe.
func engineDir() string {
	engineMu.Lock()
	defer engineMu.Unlock()
	if engineReady != "" && engineIntact() {
		return engineReady
	}
	names := engineFiles()
	if len(names) == 0 {
		return ""
	}
	base, err := os.UserCacheDir()
	if err != nil || base == "" {
		engineErrV = fmt.Errorf("не найдена папка LocalAppData: %v", err)
		return ""
	}
	root := filepath.Join(base, "goob")
	dir := filepath.Join(root, "engine-"+engineHash(names))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		engineErrV = err
		return ""
	}
	sizes := map[string]int64{}
	for _, n := range names {
		data, err := engineFS.ReadFile("engine/" + n)
		if err != nil {
			engineErrV = err
			return ""
		}
		sizes[n] = int64(len(data))
		dst := filepath.Join(dir, n)
		if st, err := os.Stat(dst); err == nil && st.Size() == int64(len(data)) {
			continue
		}
		tmp := dst + ".tmp"
		if err := os.WriteFile(tmp, data, 0o755); err != nil {
			engineErrV = err
			return ""
		}
		if err := os.Rename(tmp, dst); err != nil {
			os.Remove(tmp)
			engineErrV = err
			return ""
		}
	}
	engineErrV = nil
	engineReady = dir
	engineSizes = sizes
	if !engineCleaned {
		engineCleaned = true
		cleanOldEngines(root, dir)
	}
	return dir
}

// cleanOldEngines удаляет папки движка от прошлых версий.
func cleanOldEngines(root, keep string) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	for _, e := range entries {
		p := filepath.Join(root, e.Name())
		if e.IsDir() && strings.HasPrefix(e.Name(), "engine-") && p != keep {
			os.RemoveAll(p)
		}
	}
}

// engineProblem возвращает причину, по которой не удалось распаковать движок.
func engineProblem() error {
	engineMu.Lock()
	defer engineMu.Unlock()
	return engineErrV
}
