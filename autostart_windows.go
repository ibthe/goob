//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
)

const taskName = "goob"

func autostartEnabled() bool {
	c := exec.Command("schtasks", "/Query", "/TN", taskName)
	hideWindow(c)
	return c.Run() == nil
}

// Задача планировщика с наивысшими правами: запуск при входе без запроса UAC.
func setAutostart(on bool) error {
	var c *exec.Cmd
	if on {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		c = exec.Command("schtasks", "/Create", "/TN", taskName,
			"/TR", fmt.Sprintf(`"%s" --autostart`, exe),
			"/SC", "ONLOGON", "/RL", "HIGHEST", "/F")
	} else {
		c = exec.Command("schtasks", "/Delete", "/TN", taskName, "/F")
	}
	hideWindow(c)
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("%v: %s", err, out)
	}
	return nil
}
