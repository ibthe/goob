//go:build !windows && !darwin

package main

func platformBackend() backend { return unsupportedBackend{} }

const platformName = "эта система"

// engineDir: на этой системе движок не встраивается в программу.
func engineDir() string { return "" }
