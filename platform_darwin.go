//go:build darwin

package main

func platformBackend() backend { return macBackend{} }

const platformName = "macOS"
