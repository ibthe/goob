//go:build windows

package main

import (
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

// ensureAdmin перезапускает программу с правами администратора (запрос UAC).
// Возвращает false, если запуск от администратора не удался: без прав
// WinDivert не загрузится, и молча работать дальше нельзя.
func ensureAdmin() bool {
	if windows.GetCurrentProcessToken().IsElevated() {
		return true
	}
	exe, err := os.Executable()
	if err != nil || exe == "" {
		return false
	}
	// Аргументы экранируются целиком: раньше кавычки добавлялись только при
	// наличии пробела, и путь с `"` внутри ломал перезапуск.
	params := make([]string, 0, len(os.Args)-1)
	for _, a := range os.Args[1:] {
		params = append(params, windows.EscapeArg(a))
	}
	verb, verbErr := syscall.UTF16PtrFromString("runas")
	file, fileErr := syscall.UTF16PtrFromString(exe)
	args, argsErr := syscall.UTF16PtrFromString(strings.Join(params, " "))
	if verbErr != nil || fileErr != nil || argsErr != nil {
		return false
	}
	if err := windows.ShellExecute(0, verb, file, args, nil, windows.SW_NORMAL); err != nil {
		return false
	}
	os.Exit(0)
	return true
}

// notifyStartupError показывает сообщение до создания окна. Используется,
// когда продолжать нельзя (нет прав администратора).
func notifyStartupError(msg string) {
	text, _ := syscall.UTF16PtrFromString(msg)
	caption, _ := syscall.UTF16PtrFromString("goob")
	_, _ = windows.MessageBox(0, text, caption, windows.MB_OK|windows.MB_ICONERROR)
}
