# PCAP Ağ Trafiği Analizörü (`pcap-inspector`)

![HTML5](https://img.shields.io/badge/HTML5-E34F26?style=flat-square&logo=html5&logoColor=white)
![CSS3](https://img.shields.io/badge/CSS3-1572B6?style=flat-square&logo=css3&logoColor=white)
![Vanilla JS](https://img.shields.io/badge/JavaScript-Vanilla-F7DF1E?style=flat-square&logo=javascript&logoColor=black)
![Zero Upload](https://img.shields.io/badge/Gizlilik-%25100%20Yerel%20%E2%80%A2%20Zero--Upload-00ff9d?style=flat-square)

**PCAP Ağ Trafiği Analizörü (`pcap-inspector`)**, ağ yakalama dosyalarını (`.pcap`, `.cap`, `.pcapng`) hiçbir sunucuya yüklemeden doğrudan tarayıcı içinde bayt düzeyinde çözümleyen, harici kütüphane veya framework içermeyen %100 istemci taraflı (client-side) bir **Adli Bilişim (DFIR)** aracıdır.

🔗 **Canlı Demo:** [https://ataanilcan.github.io/pcap-inspector/](https://ataanilcan.github.io/pcap-inspector/)  
🌐 **Portföy:** [https://ataanilcan.github.io/portfolio/](https://ataanilcan.github.io/portfolio/)

---

## Öne Çıkan Özellikler

* **%100 Yerel ve Sıfır Bağımlılık (Zero-Upload & Zero-Dependency):** Harici CDN, framework veya backend gerektirmez. Tüm ikili (binary) çözümleme tarayıcı belleğinde `ArrayBuffer` ve `DataView` ile yapılır; hem GitHub Pages'te hem de doğrudan `file://` üzerinden çalışır.
* **Saf JavaScript Binary PCAP/PCAPNG Çözümleyici:**
  * **Dosya Formatları:** Libpcap (Little-Endian & Big-Endian, mikrosaniye/nanosaniye) ve temel PCAPNG (IDB/EPB) desteği.
  * **Katman Çözümleme:** Ethernet II (802.1Q VLAN dahil), Raw IP, Linux Cooked SLL, IPv4, IPv6, ARP, TCP, UDP, ICMP, DNS (sıkıştırma işaretçisi `0xC0` destekli), HTTP, FTP, Telnet ve TLS tespiti.
* **Wireshark Tarzı 3 Panelli Paket Gezgini & İnteraktif Hex Görüntüleyici:**
  * Gerçek zamanlı protokol çipleri ve IP/port/metin bazlı anlık filtreleme.
  * Katman ağacında seçilen başlığın ham baytlarını sağdaki **Hex & ASCII** dökümünde anında vurgulama ve fare ile eşzamanlı bayt/ASCII eşleştirme.
* **Gerçek İkili (Binary) Demo PCAP Üreticisi:** Sahte JSON listesi yerine, tarayıcıda geçerli IPv4 checksum'larına sahip gerçek bir `.pcap` dosyası üreterek tüm analiz ve tespit modüllerini tek tıkla test etmeyi sağlar.
* **Trafik İstatistikleri:** Saf CSS tabanlı protokol dağılımı, en aktif IP adresleri (Top Talkers) ve en çok hedeflenen servis portları.
* **DNS & Şifresiz Parola Avcısı:**
  * HTTP Basic Auth (otomatik Base64 çözümleme), HTTP Form girişleri, Bearer token, FTP (`USER`/`PASS`) ve Telnet şifresiz kimlik sızıntılarını yakalar.
  * DNS sorgu geçmişini listeler; uzunluk ve Shannon entropisi analiziyle şüpheli tünelleme sorgularını işaretler.
  * Tek tıkla ilgili pakete atlama (`#PaketNo`) desteği sunar.
* **Saldırı/Anomali Tespiti & DFIR Raporlama:**
  * **MITRE ATT&CK** eşleştirmeli otomatik kurallar: TCP SYN Port Taraması (`T1046`), ARP Spoofing (`T1557.002`), DNS Tünelleme / Veri Sızdırma (`T1071.004`), Şifresiz Kimlik İletimi (`T1552.001`) ve ICMP Tarama (`T1018`).
  * Tüm bulguları tek tıkla **Markdown (`.md`)** veya **JSON (`.json`)** DFIR raporu olarak dışa aktarır.

---

## Ekran Görüntüleri

<!-- Repoya screenshots/ klasörü açıp aldığın görselleri aşağıdaki adlarla eklersen burada otomatik görünür -->
| Paket Gezgini & Hex Dökümü | DNS & Parola Avcısı | Anomali Tespiti & Raporlama |
| :---: | :---: | :---: |
| ![Paket Gezgini](screenshots/paket-gezgini.png) | ![Parola Avcısı](screenshots/parola-avcisi.png) | ![Anomali ve Rapor](screenshots/anomali-rapor.png) |

---

## Proje Mimarisi

```text
pcap-inspector/
├── index.html            # Ana arayüz iskeleti (Wireshark-dark tema)
├── css/
│   └── style.css         # Koyu DFIR tasarım sistemi ve responsive stiller
└── js/
    ├── pcapParser.js     # Saf JS DataView binary PCAP/PCAPNG çözümleyici
    ├── demoGenerator.js  # Gerçek ikili (binary) DFIR senaryo PCAP üreticisi
    ├── hexViewer.js      # Katman senkronizasyonlu interaktif Hex & ASCII motoru
    ├── stats.js          # Protokol, Top Talkers ve Port istatistik modülü
    ├── hunter.js         # Şifresiz parola ve DNS sorgu avcısı
    ├── anomalies.js      # MITRE ATT&CK destekli anomali tespit motoru
    ├── reporter.js       # İstemci taraflı Markdown (.md) ve JSON (.json) raporlayıcı
    └── app.js            # Uygulama durumu, olay yönetimi ve filtreleme çekirdeği
```

---

## Kurulum ve Kullanım

Hiçbir derleme veya paket kurulumu gerekmez:

1. **Çevrimiçi Kullanım:** Doğrudan [https://ataanilcan.github.io/pcap-inspector/](https://ataanilcan.github.io/pcap-inspector/) adresini açın.
2. **Yerel Kullanım:** Depoyu klonlayın veya ZIP olarak indirin ve `index.html` dosyasına çift tıklayın:
   ```bash
   git clone [https://github.com/ataanilcan/pcap-inspector.git](https://github.com/ataanilcan/pcap-inspector.git)
   cd pcap-inspector
   ```
3. Sağ üstteki **Demo PCAP Yükle** butonuyla örnek saldırı senaryosunu anında inceleyebilir veya kendi `.pcap` / `.pcapng` dosyanızı sürükleyip bırakabilirsiniz.

---

## Geliştirici

**Ata Anıl Can**  
Portföy: [ataanilcan.github.io/portfolio](https://ataanilcan.github.io/portfolio/) • GitHub: [@ataanilcan](https://github.com/ataanilcan)
