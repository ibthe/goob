package main

import "errors"

// errAlreadyRunning возвращается, когда goob уже запущен.
var errAlreadyRunning = errors.New("goob уже запущен")
