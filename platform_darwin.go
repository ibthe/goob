//go:build darwin

package main

func platformBackend() backend { return macBackend{} }

const platformName = "macOS"

// engineDir: на этой системе движок не встраивается в программу.
func engineDir() string { return "" }
