//go:build windows

package main

import (
	"os/exec"
	"syscall"
)

// hideWindow запрещает показывать чёрное окно консоли у дочерних процессов.
func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
}
