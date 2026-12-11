package main

// Bağlantı testi gözlemcilerinin (Windows, Linux) ortak yardımcıları.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"
	"time"
)

var vpnKelimeleri = []string{"tap-", "tap ", "tun ", "wintun", "wireguard", "vpn", "openvpn", "fortinet", "anyconnect",
	"cisco", "zerotier", "tailscale", "nordlynx", "proton", "pangp", "globalprotect", "juniper", "sonicwall", "check point",
	"checkpoint", "l2tp", "pptp", "sstp", "ikev2", "softether", "hamachi", "radmin"}

var tunelHaric = []string{"teredo", "ip-https", "6to4", "isatap", "loopback"}

var sanalKelimeleri = []string{"hyper-v", "vethernet", "virtualbox", "vmware", "virtual adapter", "docker", "wsl", "npcap", "loopback", "wi-fi direct", "bluetooth"}

func icerir(s string, liste []string) bool {
	s = strings.ToLower(s)
	for _, k := range liste {
		if strings.Contains(s, k) {
			return true
		}
	}
	return false
}

func ouiYaz(mac []byte) string {
	if len(mac) < 3 || (mac[0] == 0 && mac[1] == 0 && mac[2] == 0) {
		return ""
	}
	return fmt.Sprintf("%02X:%02X:%02X", mac[0], mac[1], mac[2])
}

func ozelAralik(ip net.IP) bool {
	if ip == nil {
		return false
	}
	_, cgnat, _ := net.ParseCIDR("100.64.0.0/10")
	return ip.IsPrivate() || cgnat.Contains(ip)
}

var hotspotAgGecitleri = map[string]bool{"192.168.43.1": true, "172.20.10.1": true, "192.168.137.1": true, "192.168.42.129": true,
	"192.168.44.1": true, "192.168.49.1": true}

// arpSonucu: tek bir ARP yoklamasının sonucu (Windows ve Linux gözlemcileri).
type arpSonucu struct {
	sonuc, onbellek, oui string
	sureMs               int64
}

// apipasiz: 169.254.x.x (APIPA — DHCP alamamış) adreslerini çıkarır; "a.b.c.d/n" biçimi.
func apipasiz(l []string) []string {
	out := []string{}
	for _, a := range l {
		if !strings.HasPrefix(a, "169.254.") {
			out = append(out, a)
		}
	}
	return out
}

// fizikselTur: sayıma giren fiziksel bağlantı türleri (VPN, sanal, köprü, loopback hariç).
func fizikselTur(tur string) bool { return tur == "ethernet" || tur == "wifi" || tur == "mobil" }

// bagliSoketDene (v2.2.0): kaynak IP'sine (ve platform destekliyorsa arayüzün kendisine) bağlı TCP soketiyle
// ölçüm hedefinin 443 ve 80 portlarını dener. Bağlantı kurulursa ya da hedef reddederse (RST) o bağlantıdan
// internete çıkılabiliyor demektir: "ulasti". Arayüze bağlama yapılamazsa "denenmedi" (sonuç güvenilmez).
func bagliSoketDene(ctx context.Context, kaynak net.IP, arayuzNo int, arayuzAd string, hedef net.IP, zaman time.Duration) string {
	if kaynak == nil || hedef == nil {
		return "denenmedi"
	}
	portlar := []int{443, 80}
	sonuc := make(chan string, len(portlar))
	for _, port := range portlar {
		go func(port int) {
			var baglamaHatasi error
			d := net.Dialer{LocalAddr: &net.TCPAddr{IP: kaynak}, Timeout: zaman,
				Control: func(_, _ string, c syscall.RawConn) error {
					var e error
					if err := c.Control(func(fd uintptr) { e = arayuzeBagla(fd, arayuzNo, arayuzAd) }); err != nil {
						e = err
					}
					baglamaHatasi = e
					return e
				}}
			cn, err := d.DialContext(ctx, "tcp4", net.JoinHostPort(hedef.String(), fmt.Sprint(port)))
			switch {
			case err == nil:
				cn.Close()
				sonuc <- "ulasti"
			case baglamaHatasi != nil:
				sonuc <- "denenmedi"
			case reddedildiMi(err):
				sonuc <- "ulasti"
			default:
				sonuc <- "ulasamadi"
			}
		}(port)
	}
	var l []string
	for range portlar {
		l = append(l, <-sonuc)
	}
	switch {
	case varMi(l, "ulasti"):
		return "ulasti"
	case varMi(l, "denenmedi"):
		return "denenmedi"
	}
	return "ulasamadi"
}

func reddedildiMi(err error) bool {
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	var errno syscall.Errno
	return errors.As(err, &errno) && errno == 10061 // WSAECONNREFUSED
}

// arpDenemesiMi: sonuç bir gerçek deneme mi (cevap ya da cevapsızlık); atlandı/destek yok/hata sayılmaz.
func arpDenemesiMi(s string) bool { return s == "cevap" || s == "yok" || s == "zaman_asimi" }
