# 🛡️ MİRAS - Modül İnceleme ve Raporlama Aracı Sistemi

**Ağ ve Kablosuz Güvenlik Analiz Yazılımı**

![Python](https://img.shields.io/badge/Python-3.8+-blue.svg)
![License](https://img.shields.io/badge/License-Educational-green.svg)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg)

## 📋 Proje Hakkında

MİRAS, ağ güvenliği profesyonelleri ve sistem yöneticileri için geliştirilmiş kapsamlı bir güvenlik analiz aracıdır. Modern bir GUI ile ağ tarama, WiFi analizi, risk değerlendirme ve raporlama özelliklerini bir araya getirir.

### ⚠️ ETİK KULLANIM UYARISI

Bu araç **sadece eğitim amaçlı** ve **yetki sahibi olduğunuz sistemlerde** kullanılmalıdır. İzinsiz ağ taraması ve güvenlik testleri **yasalara aykırıdır** ve **suçtur**. Kullanıcı tüm sorumluluğu kabul eder.

## ✨ Özellikler

### 🌐 Ağ Keşif Modülü
- Nmap ve Scapy entegrasyonu ile güçlü tarama
- Cihaz keşfi ve parmak izi alma
- Açık port tespiti ve servis tanımlama
- Farklı tarama modları (Hızlı, Detaylı, Stealth, Agresif)
- OS (İşletim Sistemi) tespiti
- MAC adresi ve hostname çözümleme

### 📡 WiFi Analiz Modülü
- Çevredeki tüm WiFi ağlarını tarama
- Sinyal gücü analizi
- Güvenlik protokolü tespiti (WEP, WPA, WPA2, WPA3)
- Şifreleme türü analizi
- Rogue AP (sahte erişim noktası) tespiti
- Kanal kullanım istatistikleri

### 🔍 Risk Analiz Katmanı
- Port ve servis bazlı risk değerlendirmesi
- CVE referanslı zafiyet tespiti
- OWASP Top 10 uyumlu sınıflandırma
- 4 seviyeli risk skoru (Kritik, Yüksek, Orta, Düşük)
- Detaylı çözüm önerileri
- Önceliklendirilmiş güvenlik önerileri

### 📊 Raporlama Modülü
- HTML rapor oluşturma (responsive tasarım)
- PDF rapor desteği
- JSON veri export
- Excel rapor oluşturma
- Görsel istatistikler ve grafikler
- Yönetici özeti ve teknik detaylar

### 🎨 Modern GUI
- CustomTkinter ile modern arayüz
- Dark mode desteği
- Canlı log akışı
- İlerleme takibi
- Tablosal veri görüntüleme
- Sezgisel kontrol paneli

## 🚀 Kurulum

### Gereksinimler

- Python 3.8 veya üzeri
- Nmap (sistem seviyesinde yüklü olmalı)
- Windows 10/11, Linux, veya macOS

### 1. Nmap Kurulumu

**Windows:**
```powershell
# Nmap'i şu adresten indirin ve kurun:
# https://nmap.org/download.html
```

**Linux (Ubuntu/Debian):**
```bash
sudo apt-get update
sudo apt-get install nmap
```

**macOS:**
```bash
brew install nmap
```

### 2. Python Bağımlılıklarını Yükleme

```bash
# Depoyu klonlayın veya indirin
cd miras

# Virtual environment oluşturun (önerilir)
python -m venv venv

# Virtual environment'ı aktifleştirin
# Windows:
venv\Scripts\activate
# Linux/macOS:
source venv/bin/activate

# Bağımlılıkları yükleyin
pip install -r requirements.txt
```

### 3. Uygulamayı Çalıştırma

```bash
# Yönetici/root yetkisiyle çalıştırın (ağ taraması için gerekli)

# Windows (PowerShell - Yönetici olarak):
python main.py

# Linux/macOS:
sudo python3 main.py
```

## 📖 Kullanım Kılavuzu

### Temel Kullanım

1. **Uygulamayı Başlatın**: Yönetici yetkileriyle `main.py`'yi çalıştırın

2. **Ağ Taraması**:
   - Hedef IP/ağ aralığını girin (örn: `192.168.1.0/24`)
   - Tarama modunu seçin
   - Port aralığını belirleyin (örn: `1-1000`)
   - "Ağ Taramasını Başlat" butonuna tıklayın

3. **WiFi Analizi**:
   - "WiFi Taramasını Başlat" butonuna tıklayın
   - Sonuçları "WiFi Analiz" sekmesinde görüntüleyin

4. **Risk Analizi**:
   - Tarama tamamlandıktan sonra otomatik olarak yapılır
   - "Risk Analizi" sekmesinden detayları görüntüleyin

5. **Rapor Oluşturma**:
   - "Raporlar" sekmesine gidin
   - Rapor türünü seçin (HTML, PDF, JSON, Excel)
   - "Rapor Oluştur" butonuna tıklayın

### Tarama Modları

- **Hızlı Tarama**: Yaygın portları hızlıca tarar
- **Detaylı Tarama**: Servis versiyonları ve OS tespiti yapar
- **Stealth Tarama**: SYN tarama ile tespit edilmeden tarar
- **Agresif Tarama**: Zafiyet taraması dahil kapsamlı analiz

## 🏗️ Proje Yapısı

```
miras/
├── main.py                      # Ana uygulama giriş noktası
├── requirements.txt             # Python bağımlılıkları
├── README.md                    # Proje dökümantasyonu
├── modules/                     # Ana modüller
│   ├── __init__.py
│   ├── gui_module.py           # CustomTkinter GUI
│   ├── network_scanner.py      # Ağ tarama modülü
│   ├── wifi_analyzer.py        # WiFi analiz modülü
│   ├── risk_analyzer.py        # Risk değerlendirme
│   └── report_generator.py     # Rapor oluşturma
├── data/                        # Veri dosyaları
│   └── vulnerabilities.json    # CVE ve zafiyet veritabanı
├── reports/                     # Oluşturulan raporlar
└── assets/                      # Görseller ve kaynaklar
```

## 🔧 Modül Açıklamaları

### Network Scanner
- `python-nmap` ile port tarama
- `scapy` ile paket analizi
- Host keşfi ve OS tespiti
- Servis versiyonu tanımlama

### WiFi Analyzer
- Platform bazlı WiFi tarama
- Güvenlik protokolü analizi
- Sinyal gücü değerlendirmesi
- Rogue AP tespiti

### Risk Analyzer
- Kural tabanlı risk değerlendirmesi
- CVE veritabanı entegrasyonu
- OWASP Top 10 kategorileri
- Öncelikli aksiyon önerileri

### Report Generator
- HTML5/CSS3 ile modern raporlar
- PDF dönüşüm desteği
- JSON veri export
- Excel tablo oluşturma

## 🔒 Güvenlik ve Etik

### Yasal Uyarılar

1. Bu aracı **yalnızca size ait** veya **yazılı izin aldığınız** sistemlerde kullanın
2. İzinsiz ağ taraması birçok ülkede **suçtur**
3. PenTest ve güvenlik denetimi için **resmi yetkilendirme** alın
4. Sorumlu açıklama (Responsible Disclosure) prensiplerini uygulayın

### En İyi Uygulamalar

- Taramaları iş saatleri dışında yapın
- Ağ yükünü minimize edin
- Bulgularınızı güvenli bir şekilde saklayın
- Hassas verileri paylaşmadan önce anonimleştirin

## 📚 Kaynaklar ve Referanslar

- **OWASP Top 10**: https://owasp.org/Top10/
- **CVE Database**: https://nvd.nist.gov/
- **Nmap Documentation**: https://nmap.org/docs.html
- **CWE List**: https://cwe.mitre.org/

## 🤝 Katkıda Bulunma

Bu proje eğitim amaçlıdır. Geliştirme önerileri ve hata bildirimleri için issue açabilirsiniz.

## 📄 Lisans

Bu proje **eğitim amaçlı** olarak geliştirilmiştir. Ticari kullanım için izin alınmalıdır.

## 👨‍💻 Geliştirici Notları

### Teknik Detaylar

- **Mimari**: OOP (Nesne Yönelimli Programlama)
- **GUI Framework**: CustomTkinter 5.2+
- **Ağ Kütüphaneleri**: python-nmap, scapy
- **Raporlama**: Jinja2, WeasyPrint, Pandas
- **Python Versiyonu**: 3.8+

### Performans

- Çoklu thread desteği ile hızlı tarama
- Async operasyonlar ile responsive UI
- Bellek optimizasyonu
- Büyük ağlar için progress tracking

## 🐛 Bilinen Sorunlar ve Sınırlamalar

1. **Yönetici Yetkisi**: Bazı tarama özellikleri root/admin gerektirir
2. **WiFi Tarama**: Platform bazlı farklılıklar olabilir
3. **Nmap Bağımlılığı**: Sistem seviyesinde yüklü olmalı
4. **Firewall**: Bazı portlar güvenlik duvarı tarafından engellenebilir

## 📞 Destek

Sorularınız için:
- GitHub Issues kullanın
- Dokümantasyonu inceleyin
- OWASP ve CVE kaynaklarına bakın

## 🎓 Eğitim Kaynakları

Bu proje aşağıdaki konuları öğrenmek isteyenler için uygundur:

- Ağ güvenliği temel kavramları
- Python ile ağ programlama
- GUI uygulama geliştirme
- CVE ve zafiyet yönetimi
- Penetrasyon test metodolojisi
- Risk değerlendirme süreçleri

---

**⚠️ UYARI**: Bu araç sadece eğitim ve yasal güvenlik değerlendirmeleri içindir. Kötüye kullanımdan kullanıcı sorumludur.

**🛡️ Güvenli Kalın!**
