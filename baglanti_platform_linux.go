//go:build linux

package main

import (
	"runtime"

	"golang.org/x/sys/unix"
)

func isletimSistemiBilgisi() map[string]any {
	surum := ""
	var u unix.Utsname
	if unix.Uname(&u) == nil {
		surum = unix.ByteSliceToString(u.Release[:])
	}
	return map[string]any{"ad": "linux", "surum": surum, "mimari": runtime.GOARCH}
}

// arayuzeBagla: soketi arayüze bağlar (SO_BINDTODEVICE; CAP_NET_RAW gerekir — yoksa hata → "denenmedi").
func arayuzeBagla(fd uintptr, _ int, ad string) error {
	return unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, ad)
}
