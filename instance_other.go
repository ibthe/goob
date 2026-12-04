//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"syscall"
)

// acquireInstance держит flock на файле в папке настроек. Второй экземпляр
// получает ошибку и не трогает чужие процессы.
func acquireInstance() (func(), error) {
	d, err := configDir()
	if err != nil {
		return func() {}, nil
	}
	if err := os.MkdirAll(d, 0o755); err != nil {
		return func() {}, nil
	}
	f, err := os.OpenFile(filepath.Join(d, "goob.lock"), os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return func() {}, nil
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return func() {}, errAlreadyRunning
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
