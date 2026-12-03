//go:build windows

package main

import (
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

// ensureAdmin перезапускает программу с правами администратора (запрос UAC).
func ensureAdmin() {
	if windows.GetCurrentProcessToken().IsElevated() {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	var args []string
	for _, a := range os.Args[1:] {
		if strings.ContainsAny(a, " \t") {
			a = `"` + a + `"`
		}
		args = append(args, a)
	}
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(exe)
	params, _ := syscall.UTF16PtrFromString(strings.Join(args, " "))
	if err := windows.ShellExecute(0, verb, file, params, nil, windows.SW_NORMAL); err == nil {
		os.Exit(0)
	}
}
