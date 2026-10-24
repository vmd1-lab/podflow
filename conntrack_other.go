//go:build !linux

package main

import "errors"

// dumpConntrack only works on Linux; this stub lets the platform-independent code build and be tested elsewhere.
func dumpConntrack() ([]CTEntry, error) {
	return nil, errors.New("conntrack is only available on linux")
}
