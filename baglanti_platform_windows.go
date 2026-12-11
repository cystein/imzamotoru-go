//go:build windows

package main

import (
	"fmt"
	"runtime"

	"golang.org/x/sys/windows"
)

func isletimSistemiBilgisi() map[string]any {
	v := windows.RtlGetVersion()
	return map[string]any{"ad": "windows", "surum": fmt.Sprintf("%d.%d.%d", v.MajorVersion, v.MinorVersion, v.BuildNumber), "mimari": runtime.GOARCH}
}

// arayuzeBagla: IP_UNICAST_IF ile giden trafiği arayüze sabitler (Vista+). Windows varsayılanı zaten
// "strong host" gönderimdir (kaynak IP'nin arayüzü); seçenek reddedilirse yalnız kaynak IP'ye güvenilir.
func arayuzeBagla(fd uintptr, no int, _ string) error {
	const ipUnicastIf = 31
	v := uint32(no)
	v = v>>24 | (v>>8)&0xff00 | (v<<8)&0xff0000 | v<<24 // ağ bayt sırası
	windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIf, int(int32(v)))
	return nil
}
