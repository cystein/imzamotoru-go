package main

import (
	"context"
	"crypto/hmac"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// Sunucu tarafının yapacağı doğrulamanın aynısı: imza, gelen ham baytlar üzerinden.
type sahteSunucu struct {
	mu       sync.Mutex
	raporlar []map[string]any
	hatalar  []string
}

func (s *sahteSunucu) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	var istek struct {
		TestID    string `json:"test_id"`
		AnahtarNo int    `json:"anahtar_no"`
		GovdeB64  string `json:"govde_b64"`
		Imza      string `json:"imza"`
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := json.Unmarshal(b, &istek); err != nil {
		s.hatalar = append(s.hatalar, "json: "+err.Error())
		w.WriteHeader(400)
		return
	}
	govde, err := base64.StdEncoding.DecodeString(istek.GovdeB64)
	if err != nil {
		s.hatalar = append(s.hatalar, "b64")
		w.WriteHeader(400)
		return
	}
	var rapor map[string]any
	json.Unmarshal(govde, &rapor)
	nonce, _ := rapor["nonce"].(string)
	beklenen := btImza([]byte(btTestAnahtari), nonce, govde)
	if !hmac.Equal([]byte(beklenen), []byte(istek.Imza)) || istek.AnahtarNo != 0 {
		s.hatalar = append(s.hatalar, "imza tutmuyor")
		w.WriteHeader(401)
		return
	}
	if len(istek.GovdeB64) > btAzamiGovdeB64 {
		s.hatalar = append(s.hatalar, "gövde sınırı aşıldı")
	}
	s.raporlar = append(s.raporlar, rapor)
	w.Write([]byte(`{"ok":true}`))
}

type senaryoBeklentisi struct {
	olaylar     []string // raporda olması gereken olay kodları
	olmamali    []string
	engel       string
	acilma      int64 // ilk kesintinin açılma aralığı (±1500 ms); -1 = bakma
	raporTuru   string
	kalpKesilir bool
}

var beklentiler = map[string]senaryoBeklentisi{
	"d1_modem_guc":          {olaylar: []string{"kart_dustu", "kart_geldi", "ag_gecidi_kayip", "ag_gecidi_geri", "son_izleme_bitti"}, acilma: 40000, raporTuru: "nihai"},
	"d2_kablo_cek":          {olaylar: []string{"kart_dustu", "kart_geldi", "ag_gecidi_geri"}, acilma: 1000, raporTuru: "nihai"},
	"d3_wifi_kes":           {olaylar: []string{"kart_dustu", "kart_geldi"}, acilma: 2000, raporTuru: "nihai"},
	"d3b_kart_devre_disi":   {olaylar: []string{"kart_dustu"}, acilma: 2000, raporTuru: "nihai"},
	"d4_router_arkasi":      {olaylar: []string{"ag_gecidi_hic_kaybolmadi", "upnp_baglanti_durumu"}, olmamali: []string{"ag_gecidi_kayip", "kart_dustu"}, acilma: -1, raporTuru: "nihai"},
	"d5_hotspot_ucus":       {olaylar: []string{"kart_dustu", "ag_gecidi_geri"}, engel: "HOTSPOT_IPUCU", acilma: 4000, raporTuru: "nihai"},
	"d5b_usb_rndis":         {olaylar: []string{"kart_dustu"}, engel: "HOTSPOT_IPUCU", acilma: 2000, raporTuru: "nihai"},
	"d6_vpn":                {olaylar: []string{"kart_dustu"}, engel: "VPN_VARSAYILAN_YOLDA", acilma: 1000, raporTuru: "nihai"},
	"d6_coklu_kart":         {olaylar: []string{"yol_degisti", "ag_gecidi_hic_kaybolmadi"}, engel: "COKLU_AKTIF_ARAYUZ", acilma: -1, raporTuru: "nihai"},
	"d6_uyku":               {olaylar: []string{"uyku", "uyanma", "yoklama_boslugu"}, acilma: -1, raporTuru: "nihai"},
	"d6_program_kapatildi":  {olaylar: []string{"kart_dustu", "program_yeniden_baslatildi"}, acilma: -1, raporTuru: "yarim", kalpKesilir: true},
	"son_izleme_dalgalanma": {olaylar: []string{"son_izleme_basladi", "ag_gecidi_kayip", "son_izleme_bitti"}, acilma: 40000, raporTuru: "nihai"},
	"rapor_kuyrukta":        {olaylar: []string{"kart_dustu"}, acilma: 1000, raporTuru: "nihai"},
	"upnp_sifirlandi":       {olaylar: []string{"upnp_uptime_sifirlandi"}, olmamali: []string{"upnp_dis_ip_degisti"}, acilma: 40000, raporTuru: "nihai"},
	"upnp_dis_ip_degisti":   {olaylar: []string{"upnp_uptime_sifirlandi", "upnp_dis_ip_degisti"}, acilma: 40000, raporTuru: "nihai"},
	// v2.2.0 kabul senaryoları (izleme kısmı d2 gibi; ön kontrol kararları TestKabulS1S6'da)
	"s1_lan_kablo_wifi_modem": {olaylar: []string{"kart_dustu", "kart_geldi", "ag_gecidi_geri"}, engel: "IKINCI_ARAYUZ_YEREL_AG", acilma: 1000, raporTuru: "nihai"},
	"s2_superboxgo":           {olaylar: []string{"kart_dustu", "kart_geldi", "ag_gecidi_geri"}, engel: "TASINABILIR_MODEM", acilma: 1000, raporTuru: "nihai"},
	"s4_iki_internet_hatti":   {olaylar: []string{"kart_dustu", "kart_geldi", "ag_gecidi_geri"}, engel: "COKLU_AKTIF_ARAYUZ", acilma: 1000, raporTuru: "nihai"},
	"s5_telefon_ssid":         {olaylar: []string{"kart_dustu", "kart_geldi", "ag_gecidi_geri"}, engel: "TELEFON_SSID", acilma: 1000, raporTuru: "nihai"},
	"s6_ev_superbox_kablo":    {olaylar: []string{"kart_dustu", "kart_geldi", "ag_gecidi_geri"}, olmamali: []string{"test_baslamadi"}, acilma: 1000, raporTuru: "nihai"},
}

func TestSimulatorSenaryolari(t *testing.T) {
	if len(beklentiler) != len(simSenaryolar) {
		t.Fatalf("her senaryonun beklentisi olmalı: %d beklenti, %d senaryo", len(beklentiler), len(simSenaryolar))
	}
	const hiz = 50.0
	for ad := range simSenaryolar {
		ad := ad
		t.Run(ad, func(t *testing.T) { senaryoyuCalistir(t, ad, hiz) })
	}
}

func senaryoyuCalistir(t *testing.T, ad string, hiz float64) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	s := simSenaryolar[ad]
	sunucu := &sahteSunucu{}
	raporSrv := httptest.NewServer(sunucu)
	defer raporSrv.Close()

	gon := yeniBtGonderici(true, hiz)
	btYon = &btYonetici{aboneler: map[btIstemci]string{}, saatHizi: hiz, simulasyon: ad, gonderici: gon,
		hedefler: map[string]string{"canli": raporSrv.URL}}
	btYon.gozlemci = func(tt *btTest) btGozlemci {
		gon.simHata = s.simHata
		return &simGozlemci{s: s, saat: func() *btSaat { return tt.saat }, bitirFn: func() {
			select {
			case tt.bitirC <- "test_bitir":
			default:
			}
		}}
	}
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { wsIsleyici(w, r, true) }))
	defer wsSrv.Close()
	h := http.Header{}
	h.Set("Origin", "https://sgkkolitakip.web.tr")
	c, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(wsSrv.URL, "http")+"/ws", h)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	c.WriteJSON(map[string]any{"modul": "baglanti_testi", "protokol": 1, "tip": "merhaba"})
	c.WriteJSON(map[string]any{"modul": "baglanti_testi", "protokol": 1, "tip": "test_basla", "test_id": "t_" + ad,
		"nonce": "nonce-" + ad + "-0123456789", "olcum_hedefi": "203.0.113.10", "beklenen_baglanti": "modem",
		"rapor_hedefi": "canli", "parametreler": map[string]any{"son_izleme_suresi_ms": 30000}})
	// İkinci test reddedilmeli
	c.WriteJSON(map[string]any{"modul": "baglanti_testi", "protokol": 1, "tip": "test_basla", "test_id": "t_ikinci_test",
		"nonce": "nonce-ikinci-0123456789", "olcum_hedefi": "203.0.113.10", "beklenen_baglanti": "modem", "rapor_hedefi": "canli"})

	var engeller []any
	var sonDurum time.Time
	enUzunBosluk := time.Duration(0)
	ikinciReddedildi, durumSayisi := false, 0
	bitis := time.Now().Add(30 * time.Second)
	c.SetReadDeadline(bitis)
	for {
		var m map[string]any
		if err := c.ReadJSON(&m); err != nil {
			t.Fatalf("okuma: %v (rapor gelmedi)", err)
		}
		switch m["tip"] {
		case "on_kontrol":
			engeller, _ = m["engeller"].([]any)
		case "hata":
			if m["kod"] == "TEST_ZATEN_CALISIYOR" {
				ikinciReddedildi = true
			} else {
				t.Errorf("beklenmeyen hata: %v", m)
			}
		case "durum":
			durumSayisi++
			if !sonDurum.IsZero() {
				if b := time.Since(sonDurum); b > enUzunBosluk {
					enUzunBosluk = b
				}
			}
			sonDurum = time.Now()
		}
		if m["tip"] == "rapor_durumu" && m["durum"] == "hazirlaniyor" && !sonDurum.IsZero() {
			if b := time.Since(sonDurum); b > enUzunBosluk { // son kalp atışından rapora kadar
				enUzunBosluk = b
			}
			sonDurum = time.Time{}
		}
		if m["tip"] == "rapor_durumu" && (m["durum"] == "gonderildi" || m["durum"] == "reddedildi" || m["durum"] == "vazgecildi") {
			if m["durum"] != "gonderildi" {
				t.Fatalf("rapor gönderilemedi: %v; sunucu hataları: %v", m, sunucu.hatalar)
			}
			break
		}
	}
	if !ikinciReddedildi {
		t.Error("ikinci test_basla reddedilmedi")
	}
	if durumSayisi < 5 {
		t.Errorf("çok az kalp atışı: %d", durumSayisi)
	}
	durumAraligi := time.Duration(float64(time.Second) / hiz)
	if b := beklentiler[ad]; b.kalpKesilir != (enUzunBosluk > 3*durumAraligi+20*time.Millisecond) {
		t.Errorf("kalp atışı boşluğu %v (aralık %v), kesilmesi bekleniyor mu: %v", enUzunBosluk, durumAraligi, b.kalpKesilir)
	}

	sunucu.mu.Lock()
	defer sunucu.mu.Unlock()
	if len(sunucu.hatalar) > 0 || len(sunucu.raporlar) != 1 {
		t.Fatalf("sunucu: %d rapor, hatalar %v", len(sunucu.raporlar), sunucu.hatalar)
	}
	r := sunucu.raporlar[0]
	b := beklentiler[ad]
	if r["rapor_turu"] != b.raporTuru {
		t.Errorf("rapor_turu %v, beklenen %s", r["rapor_turu"], b.raporTuru)
	}
	if exe := r["exe"].(map[string]any); exe["simulasyon"] != ad {
		t.Errorf("exe.simulasyon = %v", exe["simulasyon"])
	}
	kodlar := map[string]bool{}
	for _, o := range r["olaylar"].([]any) {
		kodlar[o.(map[string]any)["kod"].(string)] = true
	}
	for _, k := range b.olaylar {
		if !kodlar[k] {
			t.Errorf("olay eksik: %s (olanlar: %v)", k, kodlar)
		}
	}
	for _, k := range b.olmamali {
		if kodlar[k] {
			t.Errorf("olmaması gereken olay: %s", k)
		}
	}
	if b.engel != "" {
		bulundu := false
		for _, e := range engeller {
			bulundu = bulundu || e == b.engel
		}
		if !bulundu {
			t.Errorf("engel %s yok: %v", b.engel, engeller)
		}
	}
	if b.acilma >= 0 {
		kes, _ := r["kesintiler"].([]any)
		if len(kes) == 0 {
			t.Fatalf("kesinti yok")
		}
		a, _ := kes[0].(map[string]any)["acilma_araligi_ms"].(float64)
		if d := int64(a) - b.acilma; d < -1500 || d > 1500 {
			t.Errorf("açılma aralığı %v ms, beklenen ~%d", a, b.acilma)
		}
	}
	t.Logf("%s: %d olay, açılma=%v, en uzun kalp boşluğu %v", ad, len(r["olaylar"].([]any)),
		func() any {
			if k, _ := r["kesintiler"].([]any); len(k) > 0 {
				return k[0].(map[string]any)["acilma_araligi_ms"]
			}
			return nil
		}(), enUzunBosluk)
}

func TestImzaVeBoyut(t *testing.T) {
	// Bilinen vektör: sunucu tarafı aynı değeri üretmeli (PROTOKOL §8.2).
	got := btImza([]byte("anahtar"), "nonce123", []byte(`{"a":1}`))
	if len(got) != 64 {
		t.Fatal(got)
	}
	if _, err := hex.DecodeString(got); err != nil {
		t.Fatal(err)
	}
	t.Logf("test vektörü: HMAC-SHA256(\"anahtar\", \"nonce123\\n{\\\"a\\\":1}\") = %s", got)

	// 15 dk sürekli dalgalanan bağlantı: gövde sınırın altına inmeli.
	var arp []btYoklamaDizisi
	sonuclar := []string{"cevap", "yok", "zaman_asimi"}
	for i := int64(0); i < 200000; i++ {
		arp = append(arp, btYoklamaDizisi{Bas: i * 500, Bit: i * 500, Sonuc: sonuclar[i%3], Adet: 1, Onbellek: "stale"})
	}
	r := btRapor{Protokol: 1, Yoklamalar: map[string]any{"arp": arp}}
	b := raporBaytlari(r, arp, nil)
	if base64.StdEncoding.EncodedLen(len(b)) > btAzamiGovdeB64 {
		t.Fatalf("gövde sınırı aşıldı: %d", base64.StdEncoding.EncodedLen(len(b)))
	}
}

func TestParametreSinirlari(t *testing.T) {
	p := btParametreleriUygula(json.RawMessage(`{"yoklama_araligi_ms":1,"test_azami_suresi_ms":99999999,"tcp_portlari":[80,0,70000,443,53,22,8080,8443],"bilinmeyen":5}`))
	if p.YoklamaAraligiMs != 100 || p.TestAzamiSuresiMs != 900000 || len(p.TCPPortlari) != 5 || p.YoklamaZamanAsimiMs > p.YoklamaAraligiMs {
		t.Fatalf("%+v", p)
	}
}

func TestImzaKaynagiAyrimi(t *testing.T) {
	if kaynakIzinli("https://kotu.example") || !kaynakIzinli("https://sgkkolitakip.web.tr") {
		t.Fatal("origin listesi")
	}
	if imzaKaynaklari["https://sgkkolitakip.web.tr"] {
		t.Fatal("eczane sitesi imza başlatabilmemeli")
	}
}

// Sahte UPnP IGD: aygıt açıklaması (iç içe WANDevice → WANConnectionDevice) + SOAP yanıtları.
func TestUPnPOkuma(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/igd.xml":
			w.Write([]byte(`<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device>
<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
<deviceList><device><deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
<deviceList><device><deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
<serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
<controlURL>/ctl/IPConn</controlURL></service></serviceList></device></deviceList></device></deviceList></device></root>`))
		case r.URL.Path == "/ctl/IPConn" && strings.Contains(r.Header.Get("SOAPAction"), "GetStatusInfo"):
			w.Write([]byte(`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetStatusInfoResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"><NewConnectionStatus>Connected</NewConnectionStatus><NewLastConnectionError>ERROR_NONE</NewLastConnectionError><NewUptime>4242</NewUptime></u:GetStatusInfoResponse></s:Body></s:Envelope>`))
		case r.URL.Path == "/ctl/IPConn" && strings.Contains(r.Header.Get("SOAPAction"), "GetExternalIPAddress"):
			w.Write([]byte(`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetExternalIPAddressResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"><NewExternalIPAddress>198.51.100.20</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	igd, err := upnpAciklamaOku(ctx, srv.URL+"/igd.xml")
	if err != nil {
		t.Fatal(err)
	}
	v, err := igd.oku(ctx)
	if err != nil || v["uptime_s"] != float64(4242) || v["baglanti"] != "Connected" || v["dis_ip"] != "198.51.100.20" {
		t.Fatalf("%v %v", v, err)
	}
	if _, err := upnpAciklamaOku(ctx, "http://8.8.8.8/igd.xml"); err == nil {
		t.Fatal("yerel olmayan IGD adresi reddedilmeli")
	}
}

// Saha raporu (2026-11-19, SGK deneme eczanesi) örüntüsü: modem portları her TCP turunda gidip
// geliyor, ARP sağlam; ARP "atlandi" turu kayıp sayılmamalı; önyükleyici MAC'i geçici.
func TestSahaOruntusu(t *testing.T) {
	tt := &btTest{ID: "t_saha", P: btParametreleriUygula(nil), saat: yeniBtSaat(1), asama: "izleme",
		tcpRLE: map[int][]btYoklamaDizisi{}, agHicKaybolmadi: true, kartAcik: true, agVar: true, arpVar: true, tcpVar: true,
		sonOUI: "7C:77:16", ilkOUI: "7C:77:16"}
	sayac := map[string]int{}
	isle := func(g btGozlem) {
		for _, o := range tt.isle(g) {
			sayac[o.Kod]++
		}
	}
	for i := 0; i < 100; i++ { // modem açık: ARP cevap, TCP her turda dönüşümlü
		isle(btGozlem{Tur: "yoklama", ARP: "cevap", Onbellek: "reachable"})
		if i%4 == 0 {
			s := map[bool]string{true: "acik", false: "zaman_asimi"}[i%8 == 0]
			isle(btGozlem{Tur: "yoklama", TCP: map[int]string{80: s, 443: s, 53: s}})
		}
		if i%10 == 5 {
			isle(btGozlem{Tur: "yoklama", ARP: "atlandi", Onbellek: "reachable"})
		}
	}
	if sayac["ag_gecidi_kayip"] != 0 {
		t.Fatalf("ARP sağlamken ağ geçidi kaybı üretildi: %v", sayac)
	}
	if sayac["tcp_kayip"] > 13 || sayac["tcp_geri"] > 13 {
		t.Fatalf("TCP olayları port başına değil birleşik olmalı: %v", sayac)
	}
	// Modem kapanır (ARP + TCP yok), önyükleyici MAC'iyle döner, sonra gerçek MAC.
	isle(btGozlem{Tur: "yoklama", ARP: "zaman_asimi", Onbellek: "reachable", TCP: map[int]string{80: "zaman_asimi"}})
	isle(btGozlem{Tur: "mac", Veri: map[string]any{"oui": "7E:70:16"}})
	isle(btGozlem{Tur: "yoklama", ARP: "cevap"})
	isle(btGozlem{Tur: "mac", Veri: map[string]any{"oui": "7C:77:16"}})
	if sayac["ag_gecidi_kayip"] != 1 || sayac["ag_gecidi_geri"] != 1 || sayac["ag_gecidi_mac_degisti"] != 2 {
		t.Fatalf("%v", sayac)
	}
	son := tt.olaylar[len(tt.olaylar)-1]
	if son.Kod != "ag_gecidi_mac_degisti" || son.Veri["ilk_oui_ye_dondu"] != true {
		t.Fatalf("son olay: %+v", son)
	}
	for _, o := range tt.olaylar {
		if o.Kod == "ag_gecidi_mac_degisti" && o.Veri["yeni_oui"] == "7E:70:16" && o.Veri["yeni_yerel_yonetimli"] != true {
			t.Fatalf("önyükleyici MAC'i yerel yönetimli işaretlenmeli: %+v", o)
		}
	}
}

func TestOnKontrolTamamla(t *testing.T) {
	// Wi-Fi'ye bağlı, eczacı "Modem (kablo ile)" seçmiş; Ethernet de internete çıkıyor (çift bağlantı).
	o := btOnKontrol{Engeller: []string{}, Bilgi: map[string]any{
		"test_arayuzu":     map[string]any{"no": 18, "tur": "wifi"},
		"hotspot_ipuclari": []string{},
		"aktif_arayuzler": []any{
			map[string]any{"no": 12, "ad": "Ethernet", "tur": "ethernet", "aciklama": "Realtek PCIe GbE", "ag_gecidi": "192.168.1.1"},
			map[string]any{"no": 18, "ad": "Wi-Fi", "tur": "wifi", "aciklama": "Intel Wi-Fi 6 AX201", "ag_gecidi": "192.168.1.1"},
		}}}
	onKontrolDegerlendir(&o, btParametreleriUygula(nil))
	onKontrolTamamla(&o, "ethernet", "")
	m := o.Bilgi["engel_mesajlari"].(map[string]string)
	if o.Bilgi["bulunan_arayuz"] != "wifi" || !varMi(o.Engeller, "ARAYUZ_UYUSMAZ") || !varMi(o.Engeller, "COKLU_AKTIF_ARAYUZ") {
		t.Fatalf("%v %v", o.Bilgi["bulunan_arayuz"], o.Engeller)
	}
	c := m["COKLU_AKTIF_ARAYUZ"]
	if !strings.Contains(c, "Wi-Fi (192.168.1.1)") || !strings.Contains(c, "Ethernet (192.168.1.1)") || !strings.Contains(c, "İnternetiniz Wi-Fi'den geliyor") ||
		!strings.Contains(c, "Ethernet bağlantısını kapatın") || !strings.Contains(c, "Test bitince yeniden açın") || strings.Contains(c, "netsh") {
		t.Fatalf("çift bağlantı mesajı: %q", c)
	}
	if m["ARAYUZ_UYUSMAZ"] != "'Modem (kablo ile)' seçtiniz, ama bilgisayarınız internete Wi-Fi ile bağlı. Seçiminizi 'Modem (Wi-Fi ile)' olarak değiştirin." {
		t.Fatalf("%q", m["ARAYUZ_UYUSMAZ"])
	}
	// Sayfa kendi seçenek adını gönderirse o kullanılır (tırnak/kontrol karakteri ayıklanır).
	o2 := btOnKontrol{Engeller: []string{}, Bilgi: map[string]any{"test_arayuzu": map[string]any{"tur": "wifi"}}}
	onKontrolTamamla(&o2, "ethernet", "Modem \"kablolu\"\n")
	if !strings.HasPrefix(o2.Bilgi["engel_mesajlari"].(map[string]string)["ARAYUZ_UYUSMAZ"], "'Modem kablolu' seçtiniz") {
		t.Fatalf("%q", o2.Bilgi["engel_mesajlari"])
	}
	// Hotspot: bilinen ağ geçidi ipucu varsa bulunan "hotspot"; seçim hotspot ise uyuşmazlık yok.
	h := btOnKontrol{Engeller: []string{}, Bilgi: map[string]any{
		"test_arayuzu": map[string]any{"tur": "wifi"}, "hotspot_ipuclari": []any{"AG_GECIDI_BILINEN_HOTSPOT_ADRESI"}}}
	onKontrolDegerlendir(&h, btParametreleriUygula(nil))
	onKontrolTamamla(&h, "hotspot", "")
	if h.Bilgi["bulunan_arayuz"] != "hotspot" || varMi(h.Engeller, "ARAYUZ_UYUSMAZ") || h.Bilgi["bulunan_arayuz_kaniti"] != "guclu" {
		t.Fatalf("%v %v", h.Bilgi, h.Engeller)
	}
}

// Sunucunun 2026-12 durduran engel listesi (Kolitakip statik_ip_ag_ortak.php).
var sunucuDurduranlar = []string{"VARSAYILAN_YOL_YOK", "AG_GECIDI_YOK", "AG_GECIDI_ERISILEMEZ", "VPN_VARSAYILAN_YOLDA", "VPN_ARAYUZU_VAR",
	"COKLU_AKTIF_ARAYUZ", "SANAL_ARAYUZ", "IPV4_YOK", "ARAYUZ_UYUSMAZ"}

func kabulCalistir(t *testing.T, senaryo, beklenen string) (btOnKontrol, []string, map[string]string) {
	t.Helper()
	o := simSenaryolar[senaryo].onKontrol()
	onKontrolDegerlendir(&o, btParametreleriUygula(nil))
	onKontrolTamamla(&o, beklenen, "")
	d := durduranEngeller(o, sunucuDurduranlar)
	return o, d, o.Bilgi["engel_mesajlari"].(map[string]string)
}

// v2.2.0 kabul ölçütleri (saha vakası 2026-12-11).
func TestKabulS1S6(t *testing.T) {
	// S1: Ethernet eczane içi ağ + Wi-Fi gerçek modem → engel yok, bilgi ipucu.
	o, d, m := kabulCalistir(t, "s1_lan_kablo_wifi_modem", "wifi")
	if len(d) != 0 || !varMi(o.Engeller, "IKINCI_ARAYUZ_YEREL_AG") || varMi(o.Engeller, "HOTSPOT_IPUCU") || o.Bilgi["internete_cikan_arayuz_sayisi"] != 1 {
		t.Fatalf("S1: durduran=%v engeller=%v", d, o.Engeller)
	}
	if !strings.Contains(m["IKINCI_ARAYUZ_YEREL_AG"], "Ethernet (192.168.0.1)") || !strings.Contains(m["IKINCI_ARAYUZ_YEREL_AG"], "kapatmanız gerekmez") {
		t.Fatalf("S1 mesaj: %q", m["IKINCI_ARAYUZ_YEREL_AG"])
	}
	// S2: aynı + SuperBoxGo, eczacı "Modem (Wi-Fi ile)" seçti → durur, taşınabilir modem mesajı.
	o, d, m = kabulCalistir(t, "s2_superboxgo", "wifi")
	if !varMi(d, "ARAYUZ_UYUSMAZ") || varMi(d, "COKLU_AKTIF_ARAYUZ") || !varMi(o.Engeller, "TASINABILIR_MODEM") || o.Bilgi["bulunan_arayuz"] != "hotspot" {
		t.Fatalf("S2: durduran=%v engeller=%v", d, o.Engeller)
	}
	u := m["ARAYUZ_UYUSMAZ"]
	if !strings.HasPrefix(u, "'Modem (Wi-Fi ile)' seçtiniz") || !strings.Contains(u, "taşınabilir bir mobil modeme (SuperBoxGo_4993)") ||
		!strings.Contains(u, "'Cep telefonu' seçeneğini seçin") || !strings.Contains(u, "güç düğmesinden") {
		t.Fatalf("S2 mesaj: %q", u)
	}
	if _, var_ := m["HOTSPOT_IPUCU"]; var_ {
		t.Fatalf("S2: uyuşmazlık varken hotspot mesajı tekrar edilmemeli: %v", m)
	}
	// S3: aynısı, "Cep telefonu" seçildi → test başlar; güç düğmesi uyarısı bilgi olarak.
	o, d, m = kabulCalistir(t, "s2_superboxgo", "hotspot")
	if len(d) != 0 || !strings.Contains(m["HOTSPOT_IPUCU"], "güç düğmesinden") {
		t.Fatalf("S3: durduran=%v mesajlar=%v", d, m)
	}
	// S4: iki internet hattı → COKLU_AKTIF_ARAYUZ aynen durdurur (gerileme yok).
	o, d, m = kabulCalistir(t, "s4_iki_internet_hatti", "ethernet")
	if !varMi(d, "COKLU_AKTIF_ARAYUZ") || varMi(o.Engeller, "IKINCI_ARAYUZ_YEREL_AG") {
		t.Fatalf("S4: durduran=%v engeller=%v", d, o.Engeller)
	}
	if !strings.Contains(m["COKLU_AKTIF_ARAYUZ"], "İnternetiniz Ethernet kablosundan geliyor") || !strings.Contains(m["COKLU_AKTIF_ARAYUZ"], "Wi-Fi'yi kapatabilir") {
		t.Fatalf("S4 mesaj: %q", m["COKLU_AKTIF_ARAYUZ"])
	}
	// S5: telefon paylaşımı SSID'i, "Modem (Wi-Fi ile)" seçimi → telefon mesajı.
	o, d, m = kabulCalistir(t, "s5_telefon_ssid", "wifi")
	if !varMi(d, "ARAYUZ_UYUSMAZ") || !varMi(o.Engeller, "TELEFON_SSID") || varMi(o.Engeller, "TASINABILIR_MODEM") ||
		!strings.Contains(m["ARAYUZ_UYUSMAZ"], "cep telefonunun internet paylaşımına (Redmi Note 12)") {
		t.Fatalf("S5: %v %v", o.Engeller, m)
	}
	// S6: ev tipi sabit Superbox, Ethernet → sorunsuz.
	o, d, _ = kabulCalistir(t, "s6_ev_superbox_kablo", "ethernet")
	if len(d) != 0 || varMi(o.Engeller, "HOTSPOT_IPUCU") || o.Bilgi["bulunan_arayuz_kaniti"] != "yok" {
		t.Fatalf("S6: durduran=%v engeller=%v", d, o.Engeller)
	}
}

func TestIkinciArayuzSinifiGuvenlik(t *testing.T) {
	y := yoklamaYerelAg
	if ikinciArayuzSinifi(y) != "yerel_ag" {
		t.Fatal("temel yerel ağ")
	}
	if ikinciArayuzSinifi(btIkinciYoklama{AgGecidiVar: false}) != "yerel_ag" {
		t.Fatal("ağ geçidi yoksa yerel")
	}
	degistir := []func(*btIkinciYoklama){
		func(y *btIkinciYoklama) { y.ARPCevap = 1 },           // ağ geçidi bir kez bile cevap verdi
		func(y *btIkinciYoklama) { y.TCPCanli = true },        // TCP'de canlı
		func(y *btIkinciYoklama) { y.Baglanti = "ulasti" },    // o bağlantıdan internete çıkılabiliyor
		func(y *btIkinciYoklama) { y.Baglanti = "denenmedi" }, // bağlı soket denenemedi
		func(y *btIkinciYoklama) { y.Kontrol = "ulasamadi" },  // yöntem test arayüzünde de çalışmadı
		func(y *btIkinciYoklama) { y.Kontrol = "denenmedi" },
		func(y *btIkinciYoklama) { y.ARPDeneme = 0 }, // ARP hiç denenemedi (yetki yok vb.)
	}
	for i, f := range degistir {
		k := yoklamaYerelAg
		f(&k)
		if ikinciArayuzSinifi(k) != "internet" {
			t.Fatalf("%d. belirsizlikte engel kalmalı: %+v", i, k)
		}
	}
}

func TestSSIDSinifi(t *testing.T) {
	p := btParametreleriUygula(nil)
	for ssid, bek := range map[string]string{"SuperBoxGo_4993": "tasinabilir_modem", "Galaxy A52 5G": "telefon", "Ahmet'in iPhone'u": "telefon",
		"TURKCELL-4G-AB12": "tasinabilir_modem", "Vodafone MiFi": "tasinabilir_modem", "Ayşe": "", "": "", "REDMI note": "telefon"} {
		if g := ssidSinifi(ssid, p); g != bek {
			t.Fatalf("%q: %q, beklenen %q", ssid, g, bek)
		}
	}
	// Sunucu listeleri değiştirebilir.
	p = btParametreleriUygula([]byte(`{"tasinabilir_modem_ssid_kaliplari":["CepNet"],"telefon_ssid_kaliplari":[]}`))
	if ssidSinifi("cepnet_12", p) != "tasinabilir_modem" || ssidSinifi("SuperBoxGo_1", p) != "" || ssidSinifi("iPhone", p) != "" {
		t.Fatal("sunucu kalıpları uygulanmadı")
	}
	// Rastgele MAC yokken SSID kalıbı ipucu üretmez (ev tipi "TurkTelekom_…").
	o := btOnKontrol{Engeller: []string{}, Bilgi: map[string]any{"test_arayuzu": map[string]any{"tur": "wifi"},
		"ag_gecidi": map[string]any{"yerel_yonetimli_mac": false}, "wifi": map[string]any{"ssid": "TurkTelekom_T1"}}}
	onKontrolDegerlendir(&o, btParametreleriUygula(nil))
	if len(o.Engeller) != 0 {
		t.Fatalf("%v", o.Engeller)
	}
	// Rastgele MAC + bilinmeyen SSID → zayıf kanıt, genel mesaj (yine 'Cep telefonu'na yönlendirir).
	o = btOnKontrol{Engeller: []string{}, Bilgi: map[string]any{"test_arayuzu": map[string]any{"tur": "wifi"},
		"ag_gecidi": map[string]any{"yerel_yonetimli_mac": true}, "wifi": map[string]any{"durum": "izin_yok", "ssid": ""}}}
	onKontrolDegerlendir(&o, btParametreleriUygula(nil))
	onKontrolTamamla(&o, "wifi", "")
	if o.Bilgi["bulunan_arayuz_kaniti"] != "zayif" || !strings.Contains(o.Bilgi["engel_mesajlari"].(map[string]string)["ARAYUZ_UYUSMAZ"], "cep telefonuna ya da taşınabilir (pilli) bir mobil modeme") {
		t.Fatalf("%v", o.Bilgi)
	}
}

func TestTekrarMesaji(t *testing.T) {
	y := &btYonetici{}
	o, d, _ := kabulCalistir(t, "s2_superboxgo", "wifi")
	tekrarUygula(&o, d, y.tekrarSay(d, "wifi"))
	if strings.HasPrefix(o.Bilgi["engel_mesajlari"].(map[string]string)["ARAYUZ_UYUSMAZ"], "Önceki denemeden") {
		t.Fatal("ilk denemede önek olmamalı")
	}
	o, d, _ = kabulCalistir(t, "s2_superboxgo", "wifi")
	tekrarUygula(&o, d, y.tekrarSay(d, "wifi"))
	if o.Bilgi["ayni_engel_tekrari"] != 2 || !strings.HasPrefix(o.Bilgi["engel_mesajlari"].(map[string]string)["ARAYUZ_UYUSMAZ"], "Önceki denemeden") {
		t.Fatalf("%v", o.Bilgi["engel_mesajlari"])
	}
	// Seçim değişince sayaç baştan.
	o, d, _ = kabulCalistir(t, "s2_superboxgo", "hotspot")
	if n := y.tekrarSay(d, "hotspot"); n != 0 {
		t.Fatalf("durduran yokken 0 olmalı: %d", n)
	}
}

type kayitIstemci struct {
	mu   sync.Mutex
	msgs []map[string]any
}

func (k *kayitIstemci) Yaz(v any) error {
	b, _ := json.Marshal(v)
	var m map[string]any
	json.Unmarshal(b, &m)
	k.mu.Lock()
	k.msgs = append(k.msgs, m)
	k.mu.Unlock()
	return nil
}

func (k *kayitIstemci) bekle(t *testing.T, tip string, alan, deger string) map[string]any {
	son := time.Now().Add(10 * time.Second)
	for time.Now().Before(son) {
		k.mu.Lock()
		for _, m := range k.msgs {
			if m["tip"] == tip && (alan == "" || fmt.Sprint(m[alan]) == deger) {
				k.mu.Unlock()
				return m
			}
		}
		k.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%s (%s=%s) gelmedi: %v", tip, alan, deger, k.msgs)
	return nil
}

func TestDurduranEngelVeOnKontrolIste(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	sunucu := &sahteSunucu{}
	srv := httptest.NewServer(sunucu)
	defer srv.Close()
	s := simSenaryolar["d6_coklu_kart"]
	btYon = &btYonetici{aboneler: map[btIstemci]string{}, saatHizi: 50, simulasyon: s.ad, gonderici: yeniBtGonderici(true, 50),
		hedefler: map[string]string{"canli": srv.URL}}
	btYon.gozlemci = func(tt *btTest) btGozlemci {
		return &simGozlemci{s: s, saat: func() *btSaat { return tt.saat }, bitirFn: func() {}}
	}
	c := &kayitIstemci{}
	// 1) test başlatmadan ön kontrol
	btYon.mesajIsle(c, []byte(`{"modul":"baglanti_testi","protokol":1,"tip":"on_kontrol_iste","olcum_hedefi":"203.0.113.10","beklenen_arayuz":"wifi","parametreler":{"durduran_engeller":["COKLU_AKTIF_ARAYUZ"]}}`))
	r := c.bekle(t, "on_kontrol_sonucu", "", "")
	if !strings.Contains(fmt.Sprint(r["engeller"]), "COKLU_AKTIF_ARAYUZ") || !strings.Contains(fmt.Sprint(r["engeller"]), "ARAYUZ_UYUSMAZ") ||
		!strings.Contains(fmt.Sprint(r["durduran_engeller"]), "COKLU_AKTIF_ARAYUZ") {
		t.Fatalf("%v", r)
	}
	// 2) durduran engelle test: izleme başlamamalı, rapor "baslamadi"
	btYon.mesajIsle(c, []byte(`{"modul":"baglanti_testi","protokol":1,"tip":"test_basla","test_id":"t_durdur_01","nonce":"nonce-durdur-0123456789","olcum_hedefi":"203.0.113.10","beklenen_baglanti":"modem","beklenen_arayuz":"ethernet","rapor_hedefi":"canli","parametreler":{"durduran_engeller":["COKLU_AKTIF_ARAYUZ"]}}`))
	ok := c.bekle(t, "on_kontrol", "izleme_basladi", "false")
	if !strings.Contains(fmt.Sprint(ok["engel_mesajlari"]), "iki ağa birden bağlı") {
		t.Fatalf("mesaj yok: %v", ok["engel_mesajlari"])
	}
	c.bekle(t, "rapor_durumu", "durum", "gonderildi")
	sunucu.mu.Lock()
	defer sunucu.mu.Unlock()
	if len(sunucu.raporlar) != 1 || sunucu.raporlar[0]["rapor_turu"] != "baslamadi" || sunucu.raporlar[0]["beklenen_arayuz"] != "ethernet" {
		t.Fatalf("%v", sunucu.raporlar)
	}
}
