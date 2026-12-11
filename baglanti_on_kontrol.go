package main

// Ön kontrolün platformdan bağımsız son adımları (PROTOKOL §4.2–4.6):
//
//   onKontrolDegerlendir (v2.2.0): gözlemcinin ham bilgisinden
//     - kaç bağlantının internete çıkabildiğini sayar (eczane içi ağa giden, internete çıkmayan ikinci
//       bağlantı "yerel_ag" sınıfındadır ve sayılmaz) → COKLU_AKTIF_ARAYUZ / IKINCI_ARAYUZ_YEREL_AG;
//     - telefon / taşınabilir mobil modem ipuçlarını toplar (rastgele ağ geçidi MAC'i + Wi-Fi SSID
//       kalıbı) → HOTSPOT_IPUCU, TASINABILIR_MODEM, TELEFON_SSID, bulunan_arayuz_kaniti.
//   onKontrolTamamla: beklenen_arayuz (sayfadaki seçim) ile bulunan bağlantıyı karşılaştırır
//     → ARAYUZ_UYUSMAZ; her engel için eczacıya gösterilecek sade Türkçe mesajı üretir (engel_mesajlari).
//   tekrarUygula: aynı durduran engel üst üste gelirse mesajı "değişiklik yapmadan aynı sonuç" diye öne alır.
//
// Karar yine sunucuda: hangi kodların testi durduracağını parametreler.durduran_engeller söyler.

import (
	"fmt"
	"runtime"
	"sort"
	"strings"
	"unicode"
)

var beklenenArayuzDegerleri = map[string]bool{"ethernet": true, "wifi": true, "hotspot": true}

// secimEtiketi: sayfadaki seçeneklerin eczacının gördüğü adları (sayfa beklenen_etiket göndermezse).
var secimEtiketi = map[string]string{"ethernet": "Modem (kablo ile)", "wifi": "Modem (Wi-Fi ile)", "hotspot": "Cep telefonu"}

// Varsayılan SSID kalıpları (küçük harf, "içerir" eşleşmesi). Sunucu parametrelerle değiştirebilir.
// Telefon kalıpları ÖNCE denenir: "Galaxy A52 5G" telefondur, "5G" kalıbına düşmemeli.
var varsayilanTelefonSSID = []string{"iphone", "galaxy", "redmi", "xiaomi", "poco", "pixel", "android", "oppo",
	"realme", "oneplus", "honor", "tecno", "infinix", "reeder", "casper via", "general mobile", "nokia"}
var varsayilanTasinabilirSSID = []string{"superboxgo", "superbox", "turkcell", "vodafone", "turktelekom", "ttnet",
	"mifi", "4g", "5g", "lte"}

// Güçlü hotspot kanıtları: tek başına "telefon/mobil cihaz" demeye yeter. Rastgele ağ geçidi MAC'i zayıftır
// (sahada normal modem önyükleyicisi de geçici rastgele MAC kullandı).
var gucluHotspotKanitlari = map[string]bool{"AG_GECIDI_BILINEN_HOTSPOT_ADRESI": true, "ARAYUZ_RNDIS": true,
	"ARAYUZ_WWAN": true, "SSID_TELEFON": true, "SSID_TASINABILIR_MODEM": true}

func turAdi(tur string) string {
	switch tur {
	case "ethernet":
		return "Ethernet (kablo)"
	case "wifi":
		return "Wi-Fi"
	case "mobil":
		return "mobil geniş bant"
	case "hotspot":
		return "telefon internet paylaşımı (hotspot)"
	case "tunel":
		return "VPN"
	case "sanal":
		return "sanal bağlantı"
	}
	return "bilinmeyen bağlantı"
}

func kisaTur(tur string) string {
	if k := map[string]string{"ethernet": "Ethernet", "wifi": "Wi-Fi", "mobil": "mobil geniş bant"}[tur]; k != "" {
		return k
	}
	return turAdi(tur)
}

// turdan: "İnternetiniz ...den geliyor" için ayrılma hâli.
func turdan(tur string) string {
	switch tur {
	case "ethernet":
		return "Ethernet kablosundan"
	case "wifi":
		return "Wi-Fi'den"
	case "mobil":
		return "mobil geniş bant bağlantısından"
	}
	return turAdi(tur) + " bağlantısından"
}

func dizi(v any) []string {
	var s []string
	switch x := v.(type) {
	case []string:
		s = x
	case []any:
		for _, e := range x {
			if t, ok := e.(string); ok {
				s = append(s, t)
			}
		}
	}
	return s
}

func haritaDizisi(v any) []map[string]any {
	var s []map[string]any
	switch x := v.(type) {
	case []map[string]any:
		s = x
	case []any:
		for _, e := range x {
			if m, ok := e.(map[string]any); ok {
				s = append(s, m)
			}
		}
	}
	return s
}

func varMi(l []string, k string) bool {
	for _, e := range l {
		if e == k {
			return true
		}
	}
	return false
}

func engelEkle(o *btOnKontrol, kod string) {
	if !varMi(o.Engeller, kod) {
		o.Engeller = append(o.Engeller, kod)
	}
}

func engelCikar(o *btOnKontrol, kod string) {
	l := []string{}
	for _, e := range o.Engeller {
		if e != kod {
			l = append(l, e)
		}
	}
	o.Engeller = l
}

// ---------------------------------------------------------------------------
// İkinci bağlantı sınıfı (v2.2.0, Düzeltme 1)
// ---------------------------------------------------------------------------

// btIkinciYoklama: test arayüzü DIŞINDAKİ bir fiziksel bağlantı için ön kontrolde toplanan ham bulgular.
type btIkinciYoklama struct {
	AgGecidiVar bool   // bu bağlantının varsayılan yolu/ağ geçidi var mı
	ARPDeneme   int    // ağ geçidine ARP denemesi (yok_destek/atlandı sayılmaz)
	ARPCevap    int    // ARP cevabı
	TCPCanli    bool   // ağ geçidinin herhangi bir TCP portu açık ya da reddetti (cihaz canlı)
	Baglanti    string // bu bağlantının IP'sine bağlı soketle ölçüm hedefine: ulasti | ulasamadi | denenmedi
	Kontrol     string // aynı denemenin TEST arayüzünden sonucu (yöntem çalışıyor mu): ulasti | ulasamadi | denenmedi
}

func (y btIkinciYoklama) harita() map[string]any {
	return map[string]any{"ag_gecidi_var": y.AgGecidiVar, "arp_deneme": y.ARPDeneme, "arp_cevap": y.ARPCevap,
		"tcp_canli": y.TCPCanli, "bagli_soket": y.Baglanti, "bagli_soket_kontrol": y.Kontrol}
}

// ikinciArayuzSinifi: "yerel_ag" (internete çıkamaz, sayılmaz) ya da "internet" (engel kalır).
// Bu bağlantı zaten varsayılan yolda değil (yol test arayüzünden geçiyor). yerel_ag için:
//   - ağ geçidi yok (dışarı çıkacak yolu yok), YA DA
//   - ağ geçidi hiç cevap vermedi (ARP en az bir kez denendi ve hepsi cevapsız, TCP de cevapsız) VE
//     bu bağlantının IP'sine bağlı soket hedefe ulaşamadı VE aynı deneme test arayüzünden ulaştı.
//
// Her belirsizlikte "internet" — engel kalır (güvenlik GEVŞEMEZ).
func ikinciArayuzSinifi(y btIkinciYoklama) string {
	if !y.AgGecidiVar {
		return "yerel_ag"
	}
	if y.ARPDeneme > 0 && y.ARPCevap == 0 && !y.TCPCanli && y.Baglanti == "ulasamadi" && y.Kontrol == "ulasti" {
		return "yerel_ag"
	}
	return "internet"
}

// ---------------------------------------------------------------------------
// SSID sınıfı (v2.2.0, Düzeltme 2)
// ---------------------------------------------------------------------------

func kucukHarf(s string) string {
	// SSID'ler çoğunlukla İngilizce: "REDMI" → "redmi". Türkçe İ/ı da düz i'ye indirgenir.
	return strings.NewReplacer("ı", "i").Replace(strings.ToLower(strings.NewReplacer("İ", "i").Replace(s)))
}

func kalipEslesir(ssid string, kaliplar []string) bool {
	sade := func(s string) string {
		return strings.NewReplacer(" ", "", "-", "", "_", "").Replace(kucukHarf(strings.TrimSpace(s)))
	}
	s := sade(ssid)
	for _, k := range kaliplar {
		if k = sade(k); k != "" && strings.Contains(s, k) {
			return true
		}
	}
	return false
}

// ssidSinifi: "telefon" | "tasinabilir_modem" | "" (bilinmiyor).
func ssidSinifi(ssid string, p btParametreler) string {
	if ssid == "" {
		return ""
	}
	if kalipEslesir(ssid, p.TelefonSSID) {
		return "telefon"
	}
	if kalipEslesir(ssid, p.TasinabilirModemSSID) {
		return "tasinabilir_modem"
	}
	return ""
}

func wifiSSID(b map[string]any) string {
	w, _ := b["wifi"].(map[string]any)
	s, _ := w["ssid"].(string)
	return s
}

// ---------------------------------------------------------------------------
// Değerlendirme
// ---------------------------------------------------------------------------

func testArayuzNo(b map[string]any) string {
	ti, _ := b["test_arayuzu"].(map[string]any)
	if ti == nil || ti["no"] == nil {
		return ""
	}
	return fmt.Sprint(ti["no"])
}

// onKontrolDegerlendir: gözlemciden sonra, onKontrolTamamla'dan önce çağrılır (motor ve simülatör aynı yol).
func onKontrolDegerlendir(o *btOnKontrol, p btParametreler) {
	if o.Bilgi == nil {
		o.Bilgi = map[string]any{}
	}
	// 1) Bağlantı sayımı: test arayüzü + internete çıkabilen (ya da sınıfı belirsiz) diğerleri.
	testNo := testArayuzNo(o.Bilgi)
	sayilan, yerel := 0, 0
	for _, a := range haritaDizisi(o.Bilgi["aktif_arayuzler"]) {
		if testNo != "" && fmt.Sprint(a["no"]) == testNo {
			a["sinif"] = "test"
			sayilan++
			continue
		}
		if s, _ := a["sinif"].(string); s == "yerel_ag" {
			yerel++
			continue
		}
		a["sinif"] = "internet"
		sayilan++
	}
	o.Bilgi["internete_cikan_arayuz_sayisi"] = sayilan
	engelCikar(o, "COKLU_AKTIF_ARAYUZ")
	if sayilan > 1 {
		engelEkle(o, "COKLU_AKTIF_ARAYUZ")
	}
	if yerel > 0 {
		engelEkle(o, "IKINCI_ARAYUZ_YEREL_AG")
	}

	// 2) Telefon / taşınabilir modem ipuçları.
	ipuclari := dizi(o.Bilgi["hotspot_ipuclari"])
	if ipuclari == nil {
		ipuclari = []string{}
	}
	ekle := func(k string) {
		if !varMi(ipuclari, k) {
			ipuclari = append(ipuclari, k)
		}
	}
	if ag, _ := o.Bilgi["ag_gecidi"].(map[string]any); ag != nil {
		if r, _ := ag["yerel_yonetimli_mac"].(bool); r {
			ekle("AG_GECIDI_RASTGELE_MAC")
		}
	}
	// SSID yalnız rastgele ağ geçidi MAC'iyle birlikte anlamlı: "TurkTelekom_…", "…5G" gibi adlar
	// ev tipi sabit modemlerde de var.
	if varMi(ipuclari, "AG_GECIDI_RASTGELE_MAC") {
		switch ssidSinifi(wifiSSID(o.Bilgi), p) {
		case "telefon":
			ekle("SSID_TELEFON")
			engelEkle(o, "TELEFON_SSID")
		case "tasinabilir_modem":
			ekle("SSID_TASINABILIR_MODEM")
			engelEkle(o, "TASINABILIR_MODEM")
		}
	}
	o.Bilgi["hotspot_ipuclari"] = ipuclari
	kanit := "yok"
	for _, k := range ipuclari {
		if gucluHotspotKanitlari[k] {
			kanit = "guclu"
			break
		}
		kanit = "zayif"
	}
	o.Bilgi["bulunan_arayuz_kaniti"] = kanit
	if len(ipuclari) > 0 {
		engelEkle(o, "HOTSPOT_IPUCU")
	}
}

// bulunanArayuz: test arayüzünün eczacının seçimiyle karşılaştırılabilir türü. Telefon ve taşınabilir
// mobil modem aynı ölçüm profilindedir ("hotspot").
func bulunanArayuz(bilgi map[string]any) string {
	if len(dizi(bilgi["hotspot_ipuclari"])) > 0 {
		return "hotspot"
	}
	ti, _ := bilgi["test_arayuzu"].(map[string]any)
	tur, _ := ti["tur"].(string)
	if tur == "mobil" {
		return "hotspot"
	}
	if tur == "" {
		return "bilinmiyor"
	}
	return tur
}

// arayuzEtiketi: "Wi-Fi (192.168.1.1)" gibi; ağ geçidi yoksa cihaz adıyla.
func arayuzEtiketi(a map[string]any) string {
	tur, _ := a["tur"].(string)
	gw, _ := a["ag_gecidi"].(string)
	if gw != "" && gw != "0.0.0.0" {
		return fmt.Sprintf("%s (%s)", kisaTur(tur), gw)
	}
	ad, _ := a["aciklama"].(string)
	if ad == "" {
		ad, _ = a["ad"].(string)
	}
	if ad == "" {
		return kisaTur(tur)
	}
	return fmt.Sprintf("%s (%s)", kisaTur(tur), ad)
}

func birlestir(l []string) string {
	switch len(l) {
	case 0:
		return ""
	case 1:
		return l[0]
	}
	return strings.Join(l[:len(l)-1], ", ") + " ve " + l[len(l)-1]
}

// temizEtiket: sayfadan gelen seçim adı — kısa, kontrol karakteri ve tırnak yok.
func temizEtiket(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range strings.TrimSpace(s) {
		if unicode.IsControl(r) || r == '\'' || r == '"' || r == '<' || r == '>' {
			continue
		}
		if n >= 60 {
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

func ssidParantez(ssid string) string {
	if ssid == "" {
		return ""
	}
	return " (" + ssid + ")"
}

// cokluMesaji: engel kaldığında hangi bağlantının nereye bağlı olduğunu söyler; kablo çıkarmayı tek yol sunmaz.
func cokluMesaji(b map[string]any) string {
	var test map[string]any
	var digerler []map[string]any
	for _, a := range haritaDizisi(b["aktif_arayuzler"]) {
		switch a["sinif"] {
		case "test":
			test = a
		case "yerel_ag":
		default:
			digerler = append(digerler, a)
		}
	}
	if test == nil || len(digerler) == 0 {
		return "Bilgisayarınız aynı anda birden fazla ağa bağlı. Test süresince yalnızca interneti sağlayan bağlantıyı açık bırakın, diğerini kapatın; test bitince yeniden açın."
	}
	tum := []string{arayuzEtiketi(test)}
	var kapat, adlar []string
	kablo, wifi := false, false
	for _, a := range digerler {
		tum = append(tum, arayuzEtiketi(a))
		tur, _ := a["tur"].(string)
		if k := kisaTur(tur); !varMi(kapat, k) {
			kapat = append(kapat, k)
		}
		if ad, _ := a["ad"].(string); ad != "" {
			adlar = append(adlar, ad)
		}
		kablo = kablo || tur == "ethernet"
		wifi = wifi || tur == "wifi"
	}
	sayi := "iki ağa"
	if len(tum) > 2 {
		sayi = "birden fazla ağa"
	}
	tt, _ := test["tur"].(string)
	var yollar []string
	if kablo {
		yollar = append(yollar, "kabloyu çıkarabilir")
	}
	if wifi {
		yollar = append(yollar, "Wi-Fi'yi kapatabilir")
	}
	if runtime.GOOS == "windows" && len(adlar) > 0 {
		yollar = append(yollar, fmt.Sprintf("Windows'ta Ağ Bağlantıları › %s › Devre dışı bırak diyebilirsiniz (yönetici izni gerekir)", adlar[0]))
	} else {
		yollar = append(yollar, "ağ ayarlarından bu bağlantıyı kesebilirsiniz")
	}
	return fmt.Sprintf("Bilgisayarınız %s birden bağlı: %s. İnternetiniz %s geliyor. Test süresince %s bağlantısını kapatın: %s. Test bitince yeniden açın.",
		sayi, birlestir(tum), turdan(tt), birlestir(kapat), strings.Join(yollar, " ya da "))
}

// uyusmazMesaji: ARAYUZ_UYUSMAZ — eczacının sayfada seçtiği adı kullanır, tek eylem önerir.
func uyusmazMesaji(o *btOnKontrol, beklenen, etiket, bulunan string) string {
	sec := etiket
	if sec == "" {
		sec = secimEtiketi[beklenen]
	}
	ssid := wifiSSID(o.Bilgi)
	switch {
	case bulunan == "hotspot" && varMi(o.Engeller, "TASINABILIR_MODEM"):
		return fmt.Sprintf("'%s' seçtiniz, ama bilgisayarınız taşınabilir bir mobil modeme%s bağlı. Bu cihazlar için testte 'Cep telefonu' seçeneğini seçin. Test sırasında cihazı güç düğmesinden kapatıp açmanız gerekecek; pilli olduğu için fişten çekmek yetmez.", sec, ssidParantez(ssid))
	case bulunan == "hotspot" && varMi(o.Engeller, "TELEFON_SSID"):
		return fmt.Sprintf("'%s' seçtiniz, ama bilgisayarınız bir cep telefonunun internet paylaşımına%s bağlı. Testte 'Cep telefonu' seçeneğini seçin.", sec, ssidParantez(ssid))
	case bulunan == "hotspot":
		return fmt.Sprintf("'%s' seçtiniz, ama bilgisayarınız bir cep telefonuna ya da taşınabilir (pilli) bir mobil modeme bağlı görünüyor. Bu cihazlar için testte 'Cep telefonu' seçeneğini seçin.", sec)
	case beklenen == "hotspot" && (bulunan == "ethernet" || bulunan == "wifi"):
		return fmt.Sprintf("'%s' seçtiniz, ama bilgisayarınız internete %s ile bir modem üzerinden bağlı. Modemle test ediyorsanız '%s' seçeneğini seçin; telefonla test ediyorsanız bilgisayarı telefonun internet paylaşımına bağlayın.", sec, kisaTur(bulunan), secimEtiketi[bulunan])
	case bulunan == "ethernet" || bulunan == "wifi":
		return fmt.Sprintf("'%s' seçtiniz, ama bilgisayarınız internete %s ile bağlı. Seçiminizi '%s' olarak değiştirin.", sec, kisaTur(bulunan), secimEtiketi[bulunan])
	}
	return fmt.Sprintf("'%s' seçtiniz, ama bilgisayarınızın internete nasıl bağlandığı anlaşılamadı (%s). Testi modem ya da telefon bağlantısıyla yapın.", sec, turAdi(bulunan))
}

// onKontrolTamamla: beklenen arayüz denetimi + engel mesajları. o.Bilgi dolu olmalı.
func onKontrolTamamla(o *btOnKontrol, beklenen, etiket string) {
	etiket = temizEtiket(etiket)
	bulunan := bulunanArayuz(o.Bilgi)
	o.Bilgi["bulunan_arayuz"] = bulunan
	if beklenen != "" {
		o.Bilgi["beklenen_arayuz"] = beklenen
		if etiket != "" {
			o.Bilgi["beklenen_etiket"] = etiket
		}
		if bulunan != beklenen {
			engelEkle(o, "ARAYUZ_UYUSMAZ")
		}
	}
	ssid := wifiSSID(o.Bilgi)
	mesajlar := map[string]string{}
	for _, kod := range o.Engeller {
		switch kod {
		case "COKLU_AKTIF_ARAYUZ":
			mesajlar[kod] = cokluMesaji(o.Bilgi)
		case "IKINCI_ARAYUZ_YEREL_AG":
			var l []string
			for _, a := range haritaDizisi(o.Bilgi["aktif_arayuzler"]) {
				if a["sinif"] == "yerel_ag" {
					l = append(l, arayuzEtiketi(a))
				}
			}
			mesajlar[kod] = fmt.Sprintf("%s bağlantınız internete çıkmıyor (büyük olasılıkla eczane içi ağınız); test için kapatmanız gerekmez.", birlestir(l))
		case "ARAYUZ_UYUSMAZ":
			mesajlar[kod] = uyusmazMesaji(o, beklenen, etiket, bulunan)
		case "HOTSPOT_IPUCU":
			if varMi(o.Engeller, "ARAYUZ_UYUSMAZ") && bulunan == "hotspot" {
				continue // aynı şeyi uyuşmazlık mesajı söylüyor
			}
			switch {
			case varMi(o.Engeller, "TASINABILIR_MODEM"):
				mesajlar[kod] = fmt.Sprintf("Bilgisayarınız taşınabilir bir mobil modeme%s bağlı. Test sırasında cihazı güç düğmesinden kapatıp açın; pilli olduğu için fişten çekmek yetmez.", ssidParantez(ssid))
			case varMi(o.Engeller, "TELEFON_SSID"):
				mesajlar[kod] = fmt.Sprintf("Bilgisayarınız bir cep telefonunun internet paylaşımına%s bağlı.", ssidParantez(ssid))
			default:
				mesajlar[kod] = "Bilgisayarınız bir cep telefonuna ya da taşınabilir (pilli) bir mobil modeme bağlı görünüyor."
			}
		case "VPN_VARSAYILAN_YOLDA":
			mesajlar[kod] = "İnternet trafiğiniz bir VPN programı üzerinden gidiyor. Test için VPN'i kapatın (programın simgesinden bağlantıyı kesin), sonra yeniden kontrol edin."
		case "VPN_ARAYUZU_VAR":
			vpn, _ := o.Bilgi["vpn"].(map[string]any)
			adlar := strings.Join(dizi(vpn["arayuzler"]), ", ")
			mesajlar[kod] = fmt.Sprintf("Bilgisayarda açık bir VPN bağlantısı var (%s). Test için bağlantısını kesin, sonra yeniden kontrol edin.", adlar)
		case "SANAL_ARAYUZ":
			mesajlar[kod] = "Bilgisayarınız internete sanal bir bağlantı üzerinden çıkıyor. Testi gerçek ağ bağlantısıyla (kablo ya da Wi-Fi) yapın."
		case "AG_GECIDI_ERISILEMEZ":
			mesajlar[kod] = "Modeminize ulaşılamıyor. İnternet bağlantınızı kontrol edip yeniden deneyin."
		case "VARSAYILAN_YOL_YOK", "AG_GECIDI_YOK", "IPV4_YOK":
			mesajlar[kod] = "Bilgisayarınızın internet bağlantısı bulunamadı. Bağlantınızı kontrol edip yeniden deneyin."
		case "ARP_DESTEKLENMIYOR":
			mesajlar[kod] = "Bu bağlantı türünde modem doğrudan izlenemiyor; ölçüm daha sınırlı olacak."
		}
	}
	o.Bilgi["engel_mesajlari"] = mesajlar
}

// durduranEngeller: sunucunun "testi başlatma" dediği engellerden bu ön kontrolde bulunanlar.
func durduranEngeller(o btOnKontrol, liste []string) []string {
	var d []string
	for _, k := range liste {
		if varMi(o.Engeller, k) {
			d = append(d, k)
		}
	}
	return d
}

// engelImzasi: aynı durumun tekrarını tanımak için (durduran engeller + seçim).
func engelImzasi(durduran []string, beklenen string) string {
	l := append([]string{}, durduran...)
	sort.Strings(l)
	return beklenen + "|" + strings.Join(l, ",")
}

const tekrarOneki = "Önceki denemeden bu yana bağlantınızda bir değişiklik görülmedi; bu adımı yapmadan yeniden denemek aynı sonucu verir. "

// tekrarUygula: ayni_engel_tekrari'ni yazar; 2 ve üstünde ilk durduran engelin mesajını öne alır.
func tekrarUygula(o *btOnKontrol, durduran []string, tekrar int) {
	o.Bilgi["ayni_engel_tekrari"] = tekrar
	if tekrar < 2 || len(durduran) == 0 {
		return
	}
	m, _ := o.Bilgi["engel_mesajlari"].(map[string]string)
	if m == nil {
		return
	}
	for _, k := range durduran {
		if s, ok := m[k]; ok && s != "" {
			m[k] = tekrarOneki + s
			return
		}
	}
}
