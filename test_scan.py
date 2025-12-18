"""
Hızlı test scripti - Network Scanner'ı test et
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent / "modules"))

from modules.network_scanner import NetworkScanner

def progress_update(value):
    print(f"İlerleme: {int(value * 100)}%")

print("=" * 60)
print("MİRAS Network Scanner Test")
print("=" * 60)

scanner = NetworkScanner()

print("\n🔍 192.168.1.0/24 ağı taranıyor...\n")

results = scanner.scan(
    target="192.168.1.0/24",
    port_range="1-100",
    scan_mode="Hızlı Tarama",
    progress_callback=progress_update
)

print("\n" + "=" * 60)
print(f"✅ Tarama tamamlandı! {len(results)} cihaz bulundu.")
print("=" * 60)

if results:
    for i, host in enumerate(results, 1):
        print(f"\n📡 Cihaz #{i}")
        print(f"  IP: {host['ip']}")
        print(f"  Hostname: {host['hostname']}")
        print(f"  MAC: {host['mac']}")
        print(f"  Vendor: {host['vendor']}")
        print(f"  Cihaz Tipi: {host['device_type']}")
        print(f"  Durum: {host['status']}")
        if host['ports']:
            print(f"  Açık Portlar: {', '.join(map(str, host['ports']))}")
else:
    print("\n⚠️ Hiç cihaz bulunamadı!")
    print("Kontrol edin:")
    print("  - Yönetici yetkisiyle çalıştırıldı mı?")
    print("  - Doğru ağ aralığı girildi mi? (ipconfig ile kontrol edin)")
    print("  - Nmap kurulu mu? (nmap --version)")

print("\n")
