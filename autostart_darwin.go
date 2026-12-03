//go:build darwin

package main

import (
	"fmt"
	"os"
	"path/filepath"
)

func plistPath() string {
	h, _ := os.UserHomeDir()
	return filepath.Join(h, "Library", "LaunchAgents", "io.github.goob.plist")
}

func autostartEnabled() bool {
	_, err := os.Stat(plistPath())
	return err == nil
}

func setAutostart(on bool) error {
	p := plistPath()
	if !on {
		err := os.Remove(p)
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	body := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key><string>io.github.goob</string>
	<key>ProgramArguments</key>
	<array><string>%s</string><string>--autostart</string></array>
	<key>RunAtLoad</key><true/>
</dict>
</plist>
`, exe)
	return os.WriteFile(p, []byte(body), 0o644)
}
