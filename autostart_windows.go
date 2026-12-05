//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"

	"golang.org/x/sys/windows"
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
		// Кавычки вокруг пути обязательны, если в нём есть пробелы;
		// windows.EscapeArg делает это корректно.
		tr := windows.EscapeArg(exe) + " --autostart"
		c = exec.Command("schtasks", "/Create", "/TN", taskName,
			"/TR", tr, "/SC", "ONLOGON", "/RL", "HIGHEST", "/F")
	} else {
		c = exec.Command("schtasks", "/Delete", "/TN", taskName, "/F")
	}
	hideWindow(c)
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("%v: %s", err, truncate(string(out), 300))
	}
	return nil
}
