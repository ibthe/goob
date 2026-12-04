//go:build !windows && !darwin

package main

func platformBackend() backend { return unsupportedBackend{} }

const platformName = "эта система"
