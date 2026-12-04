//go:build windows

package main

import (
	"errors"

	"golang.org/x/sys/windows"
)

// acquireInstance не даёт запустить второй goob: два экземпляра дерутся за
// WinDivert и за порт 1080, а Cleanup второго гасит процессы первого.
func acquireInstance() (func(), error) {
	name, err := windows.UTF16PtrFromString(`Global\goob-single-instance`)
	if err != nil {
		return func() {}, err
	}
	h, err := windows.CreateMutex(nil, false, name)
	if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		// Не смогли создать мьютекс - не мешаем работать.
		return func() {}, nil
	}
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		if h != 0 {
			_ = windows.CloseHandle(h)
		}
		return func() {}, errAlreadyRunning
	}
	return func() {
		if h != 0 {
			_ = windows.CloseHandle(h)
		}
	}, nil
}
