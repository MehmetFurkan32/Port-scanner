import socket
import argparse
import json
import sys
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor


# ---------- Risk Bilgi Veritabanı ----------

RISK_BILGISI = {
    21: {"servis": "FTP", "risk": "Orta/Yüksek",
         "aciklama": "FTP genelde şifresiz (plaintext) çalışır, kullanıcı adı/şifre ağ üzerinde açık gönderilebilir. Anonymous login açıksa ciddi risk oluşturur."},
    22: {"servis": "SSH", "risk": "Düşük",
         "aciklama": "Şifreli bağlantı sağlar, genelde güvenlidir. Ancak eski versiyonlarda bilinen zafiyetler olabilir, versiyon kontrolü önemlidir."},
    23: {"servis": "Telnet", "risk": "Yüksek",
         "aciklama": "Tüm veri (şifreler dahil) şifresiz iletilir. Günümüzde kullanılması güvenlik açısından büyük risktir, SSH ile değiştirilmelidir."},
    25: {"servis": "SMTP", "risk": "Orta",
         "aciklama": "Mail sunucusu. Yanlış yapılandırılırsa 'open relay' olup spam göndermek için kötüye kullanılabilir."},
    53: {"servis": "DNS", "risk": "Düşük",
         "aciklama": "Domain isim çözümleme servisi. Yanlış yapılandırılmış DNS sunucuları zone transfer gibi bilgi sızıntılarına açık olabilir."},
    80: {"servis": "HTTP", "risk": "Orta",
         "aciklama": "Şifresiz web trafiği. Giriş sayfaları gibi hassas işlemler HTTPS (443) yerine burada yapılıyorsa risklidir."},
    135: {"servis": "RPC (Windows)", "risk": "Orta/Yüksek",
          "aciklama": "Windows RPC servisi. Geçmişte uzaktan kod çalıştırma zafiyetlerine (örn. Blaster solucanı) konu olmuştur."},
    139: {"servis": "NetBIOS", "risk": "Orta",
          "aciklama": "Eski Windows dosya paylaşım protokolü. Yanlış yapılandırılmış paylaşımlar bilgi sızıntısına yol açabilir."},
    443: {"servis": "HTTPS", "risk": "Düşük",
          "aciklama": "Şifreli web trafiği, standart ve genelde güvenli. SSL/TLS versiyonu ve sertifika güncelliği yine de kontrol edilmeli."},
    445: {"servis": "SMB", "risk": "Yüksek",
          "aciklama": "Windows dosya paylaşımı. EternalBlue (MS17-010) gibi kritik zafiyetlerin hedefi olmuştur (WannaCry fidye yazılımı bunu kullanmıştı). Güncel olmayan sistemlerde ciddi risk."},
    3306: {"servis": "MySQL", "risk": "Orta/Yüksek",
           "aciklama": "Veritabanı servisi. Dışarıya açık olmaması, sadece gerekli IP'lerden erişilebilir olması önerilir."},
    3389: {"servis": "RDP", "risk": "Yüksek",
           "aciklama": "Uzak masaüstü bağlantısı. İnternete açık RDP, brute-force ve fidye yazılımı saldırılarının en sık hedeflerinden biridir."},
}


def risk_degerlendir(port):
    if port in RISK_BILGISI:
        return RISK_BILGISI[port]
    return {
        "servis": "Bilinmiyor",
        "risk": "Belirsiz",
        "aciklama": "Bu port için önceden tanımlı bir risk bilgisi yok, manuel araştırma önerilir."
    }


# ---------- Tarama Fonksiyonları ----------

def grab_banner(host, port):
    """Bir porta bağlanıp, servisin kendini tanıttığı ilk mesajı (varsa) okur."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2)
        sock.connect((host, port))
        banner = sock.recv(1024).decode(errors="ignore").strip()
        sock.close()
        return banner
    except Exception:
        return ""


def check_port(host, port):
    """Belirtilen portun açık olup olmadığını kontrol eder, açıksa banner da yakalar."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)
        result = sock.connect_ex((host, port))
        sock.close()

        if result == 0:
            banner = grab_banner(host, port)
            return (port, banner)
        return None
    except Exception:
        return None


def host_gecerli_mi(host):
    """Taramaya başlamadan önce host'un çözülüp çözülemediğini kontrol eder."""
    try:
        socket.gethostbyname(host)
        return True
    except socket.gaierror:
        return False


def scan_range(host, start_port, end_port, max_workers=100):
    """Verilen port aralığını thread havuzu kullanarak paralel şekilde tarar."""
    open_ports = []

    print(f"{host} taranıyor, port {start_port}-{end_port} arası...")

    ports = range(start_port, end_port + 1)

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        results = executor.map(lambda port: check_port(host, port), ports)

        for result in results:
            if result:
                port, banner = result
                risk = risk_degerlendir(port)

                print(f"[+] Port {port} açık ({risk['servis']}) — Risk: {risk['risk']}")
                if banner:
                    print(f"    Banner: {banner}")

                open_ports.append({
                    "port": port,
                    "banner": banner,
                    "servis": risk["servis"],
                    "risk_seviyesi": risk["risk"],
                    "aciklama": risk["aciklama"]
                })

    return open_ports


# ---------- Rapor Fonksiyonları ----------

def save_json_report(host, open_ports, filename="rapor.json"):
    report = {
        "hedef": host,
        "tarama_tarihi": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "acik_port_sayisi": len(open_ports),
        "portlar": open_ports
    }

    with open(filename, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=4, ensure_ascii=False)

    print(f"\nJSON rapor kaydedildi: {filename}")


def save_html_report(host, open_ports, filename="rapor.html"):
    tarih = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    renk_tablosu = {
        "Yüksek": "#e74c3c",
        "Orta/Yüksek": "#e67e22",
        "Orta": "#f39c12",
        "Düşük": "#27ae60",
        "Belirsiz": "#95a5a6"
    }

    satirlar = ""
    for p in open_ports:
        risk_renk = renk_tablosu.get(p["risk_seviyesi"], "#95a5a6")

        satirlar += f"""
        <tr>
            <td>{p['port']}</td>
            <td>{p['servis']}</td>
            <td style="color: {risk_renk}; font-weight: bold;">{p['risk_seviyesi']}</td>
            <td>{p['aciklama']}</td>
            <td>{p['banner'] if p['banner'] else 'Bilgi alınamadı'}</td>
        </tr>
        """

    if not open_ports:
        satirlar = """
        <tr>
            <td colspan="5" style="text-align:center; color:#888;">Açık port bulunamadı.</td>
        </tr>
        """

    html_icerik = f"""
    <!DOCTYPE html>
    <html lang="tr">
    <head>
        <meta charset="UTF-8">
        <title>Tarama Raporu - {host}</title>
        <style>
            body {{ font-family: Arial, sans-serif; margin: 40px; background-color: #f4f4f4; }}
            h1 {{ color: #2c3e50; }}
            table {{ border-collapse: collapse; width: 100%; background-color: white; }}
            th, td {{ border: 1px solid #ddd; padding: 10px; text-align: left; }}
            th {{ background-color: #2c3e50; color: white; }}
            tr:nth-child(even) {{ background-color: #f9f9f9; }}
            .ozet {{ margin-bottom: 20px; }}
        </style>
    </head>
    <body>
        <h1>Port Tarama Raporu</h1>
        <div class="ozet">
            <p><strong>Hedef:</strong> {host}</p>
            <p><strong>Tarama Tarihi:</strong> {tarih}</p>
            <p><strong>Açık Port Sayısı:</strong> {len(open_ports)}</p>
        </div>
        <table>
            <tr>
                <th>Port</th>
                <th>Servis</th>
                <th>Risk Seviyesi</th>
                <th>Açıklama</th>
                <th>Banner</th>
            </tr>
            {satirlar}
        </table>
    </body>
    </html>
    """

    with open(filename, "w", encoding="utf-8") as f:
        f.write(html_icerik)

    print(f"HTML rapor kaydedildi: {filename}")


# ---------- Ana Program ----------

def main():
    parser = argparse.ArgumentParser(description="Basit port tarayıcı ve risk değerlendirme aracı")
    parser.add_argument("host", help="Taranacak IP veya domain")
    parser.add_argument("--start", type=int, default=1, help="Başlangıç portu")
    parser.add_argument("--end", type=int, default=1000, help="Bitiş portu")

    args = parser.parse_args()

    if args.start < 1 or args.end > 65535:
        print("Hata: Port numaraları 1 ile 65535 arasında olmalı.")
        sys.exit(1)

    if args.start > args.end:
        print("Hata: Başlangıç portu, bitiş portundan büyük olamaz.")
        sys.exit(1)

    print(f"{args.host} adresi kontrol ediliyor...")
    if not host_gecerli_mi(args.host):
        print(f"Hata: '{args.host}' adresine ulaşılamıyor. Domain/IP'yi kontrol et.")
        sys.exit(1)

    try:
        sonuclar = scan_range(args.host, args.start, args.end)
    except KeyboardInterrupt:
        print("\nTarama kullanıcı tarafından durduruldu (Ctrl+C).")
        sys.exit(0)

    print("\n--- Tarama tamamlandı ---")
    if not sonuclar:
        print("Hiçbir açık port bulunamadı.")
    else:
        for r in sonuclar:
            print(f"Port {r['port']} ({r['servis']}): Risk={r['risk_seviyesi']}")

    save_json_report(args.host, sonuclar)
    save_html_report(args.host, sonuclar)


if __name__ == "__main__":
    main()