# Port Scanner & Risk Analyzer

Basit ama fonksiyonel bir ağ port tarama aracı. Belirtilen bir IP/domain üzerinde port taraması yapar, açık portlardaki servisleri tespit eder (banner grabbing), bilinen güvenlik risklerine göre değerlendirme yapar ve sonuçları JSON/HTML formatında raporlar.

## Özellikler

- Çoklu thread (multi-threading) ile hızlı port taraması
- Banner grabbing ile servis/versiyon tespiti
- Bilinen portlar için otomatik risk değerlendirmesi (FTP, SSH, SMB, RDP vb.)
- JSON formatında makine okunabilir rapor
- Renkli, görsel HTML raporu
- Komut satırından parametre alma (argparse)
- Hatalı girdi ve bağlantı hatalarına karşı koruma

## Kullanılan Teknolojiler

- Python 3
- `socket` — ağ bağlantıları
- `concurrent.futures.ThreadPoolExecutor` — çoklu thread ile hızlandırma
- `argparse` — komut satırı arayüzü
- `json` — rapor formatlama

## Kurulum

```bash
git clone https://github.com/MehmetFurkan32/Port-scanner.git
cd Port-scanner
python scanner.py --help
```

Ek bir kütüphane kurulumu gerekmez, sadece Python'ın standart kütüphaneleri kullanılmıştır.

## Kullanım

```bash
python scanner.py <host> --start <baslangic_portu> --end <bitis_portu>
```

**Örnek:**

```bash
python scanner.py scanme.nmap.org --start 1 --end 1000
```

**Çıktı:**

```
scanme.nmap.org taranıyor, port 1-1000 arası...
[+] Port 22 açık (SSH) — Risk: Düşük
    Banner: SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13
[+] Port 80 açık (HTTP) — Risk: Orta

--- Tarama tamamlandı ---
JSON rapor kaydedildi: rapor.json
HTML rapor kaydedildi: rapor.html
```

Tarama sonunda proje klasöründe `rapor.json` ve `rapor.html` dosyaları oluşur.

## Yasal Uyarı

Bu araç yalnızca eğitim amaçlıdır. Yalnızca **kendi sistemlerinizde** veya **açıkça izin verilmiş** ortamlarda (örn. scanme.nmap.org) kullanınız. İzinsiz sistemlere yapılan tarama birçok ülkede yasa dışıdır.

## Öğrenilen Kavramlar

- TCP bağlantı mantığı ve socket programlama
- Threading ile performans optimizasyonu
- Yaygın servislerin güvenlik risklerinin değerlendirilmesi
- JSON/HTML rapor üretimi
- Komut satırı arayüzü tasarımı (argparse)
- Hata yönetimi ve kullanıcı girdisi doğrulama

## Geliştirme Fikirleri

- [ ] HTTP servisleri için özel banner/header tespiti
- [ ] Filtered/closed port ayrımı
- [ ] Nmap XML çıktısı analiz desteği
- [ ] CVE veritabanı entegrasyonu (banner versiyonuna göre otomatik CVE arama)