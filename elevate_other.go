//go:build !windows

package main

// ensureAdmin: на macOS и Linux повышение прав отдельной функцией не нужно.
func ensureAdmin() bool { return true }

func notifyStartupError(string) {}
