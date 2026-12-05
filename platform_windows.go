//go:build windows

package main

func platformBackend() backend { return winBackend{} }

// platformName используется в сообщениях об ошибках.
const platformName = "Windows"
