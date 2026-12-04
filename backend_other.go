//go:build !windows && !darwin

package main

import (
	"errors"
	"net/url"
	"os/exec"
)

// unsupportedBackend: goob сейчас собирается только под Windows и macOS.
// Раньше на Linux подставлялся macBackend, и приложение дёргало networksetup,
// которого там нет, вместо честного сообщения.
type unsupportedBackend struct{}

var errUnsupported = errors.New("goob сейчас работает только на Windows и macOS")

func (unsupportedBackend) Name() string           { return "нет" }
func (unsupportedBackend) ProxyAddr() string      { return "" }
func (unsupportedBackend) Strategies() []Strategy { return nil }
func (unsupportedBackend) Parallel() int          { return 1 }
func (unsupportedBackend) Enable() error          { return errUnsupported }
func (unsupportedBackend) Disable() error          { return nil }
func (unsupportedBackend) Recheck() error         { return errUnsupported }
func (unsupportedBackend) Cleanup()               {}

func (unsupportedBackend) Start(Strategy, int) (*exec.Cmd, *url.URL, error) {
	return nil, nil, errUnsupported
}
