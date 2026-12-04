//go:build windows

package main

import (
	"os/exec"
	"syscall"
)

// hideWindow запрещает показывать чёрное окно консоли у дочерних процессов.
// CREATE_NO_WINDOW (0x08000000) уже подразумевает скрытое окно: ставить
// HideWindow вместе с ним не нужно.
func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x08000000}
}
