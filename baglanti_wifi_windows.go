//go:build windows

package main

// Wi-Fi bağlantı bilgisi (v2.2.0, PROTOKOL §4.6): YALNIZ test arayüzünün o an bağlı olduğu ağın SSID ve
// BSSID'i (WlanQueryInterface, wlan_intf_opcode_current_connection). Tarama listesi okunmaz.
// wlanapi.dll geç yüklenir: WLAN hizmeti olmayan sistemlerde (Server) program yine açılır.
// Windows 11 24H2+'da konum izni kapalıysa SSID boş/erişim reddi gelir → durum "izin_yok".

import (
	"fmt"
	"strings"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wlanapi                = windows.NewLazySystemDLL("wlanapi.dll")
	procWlanOpenHandle     = wlanapi.NewProc("WlanOpenHandle")
	procWlanCloseHandle    = wlanapi.NewProc("WlanCloseHandle")
	procWlanQueryInterface = wlanapi.NewProc("WlanQueryInterface")
	procWlanFreeMemory     = wlanapi.NewProc("WlanFreeMemory")
)

// WLAN_CONNECTION_ATTRIBUTES yerleşimi (mingw wlanapi.h ile derleyicide doğrulandı):
// isState@0, wlanAssociationAttributes@520 → dot11Ssid{uSSIDLength@520, ucSSID[32]@524}, dot11Bssid@560.
const (
	wlanOpcodeCurrentConnection = 7
	wlanStateConnected          = 1
	wlanSSIDBoyOfs              = 520
	wlanSSIDOfs                 = 524
	wlanBSSIDOfs                = 560
	wlanAsgariBoy               = 566
)

func wifiBilgisi(guidStr string) (bilgi map[string]any) {
	bilgi = map[string]any{"durum": "yok_destek", "ssid": "", "bssid": "", "bssid_yerel_yonetimli": false}
	defer func() {
		if r := recover(); r != nil {
			bilgi["durum"], bilgi["hata"] = "hata", fmt.Sprint(r)
		}
	}()
	if wlanapi.Load() != nil || procWlanQueryInterface.Find() != nil {
		return
	}
	guid, err := windows.GUIDFromString(guidStr)
	if err != nil {
		bilgi["durum"], bilgi["hata"] = "hata", "guid"
		return
	}
	var surum uint32
	var h windows.Handle
	if r, _, _ := procWlanOpenHandle.Call(2, 0, uintptr(unsafe.Pointer(&surum)), uintptr(unsafe.Pointer(&h))); r != 0 {
		bilgi["durum"], bilgi["hata"] = wlanHataDurumu(r), int(r)
		return
	}
	defer procWlanCloseHandle.Call(uintptr(h), 0)
	var boy uint32
	var veri unsafe.Pointer
	var tur uint32
	r, _, _ := procWlanQueryInterface.Call(uintptr(h), uintptr(unsafe.Pointer(&guid)), wlanOpcodeCurrentConnection, 0,
		uintptr(unsafe.Pointer(&boy)), uintptr(unsafe.Pointer(&veri)), uintptr(unsafe.Pointer(&tur)))
	if r != 0 {
		bilgi["durum"], bilgi["hata"] = wlanHataDurumu(r), int(r)
		return
	}
	defer procWlanFreeMemory.Call(uintptr(veri))
	if veri == nil || boy < wlanAsgariBoy {
		bilgi["durum"] = "hata"
		return
	}
	b := unsafe.Slice((*byte)(veri), boy)
	if durum := *(*uint32)(unsafe.Pointer(&b[0])); durum != wlanStateConnected {
		bilgi["durum"] = "bagli_degil"
		return
	}
	n := *(*uint32)(unsafe.Pointer(&b[wlanSSIDBoyOfs]))
	if n > 32 {
		n = 32
	}
	ssid := string(b[wlanSSIDOfs : wlanSSIDOfs+int(n)])
	if !utf8.ValidString(ssid) {
		ssid = strings.ToValidUTF8(ssid, "?")
	}
	ssid = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, ssid)
	bssid := b[wlanBSSIDOfs : wlanBSSIDOfs+6]
	bos := true
	for _, x := range bssid {
		bos = bos && x == 0
	}
	if ssid == "" && bos {
		bilgi["durum"] = "izin_yok" // 24H2+: konum izni yokken alanlar boş döner
		return
	}
	bilgi["durum"], bilgi["ssid"] = "okundu", ssid
	if !bos {
		bilgi["bssid"] = fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X", bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5])
		bilgi["bssid_yerel_yonetimli"] = bssid[0]&0x02 != 0
	}
	return
}

func wlanHataDurumu(r uintptr) string {
	switch r {
	case 5: // ERROR_ACCESS_DENIED
		return "izin_yok"
	case 1062: // ERROR_SERVICE_NOT_ACTIVE (WLAN AutoConfig kapalı)
		return "servis_yok"
	}
	return "hata"
}
