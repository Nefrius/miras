"""
MİRAS - Modül İnceleme ve Raporlama Aracı Sistemi
Ağ ve Kablosuz Güvenlik Analiz Yazılımı

Ana Uygulama Giriş Noktası
"""

import sys
import os
import ctypes
from pathlib import Path

# Modül yollarını ekle
sys.path.insert(0, str(Path(__file__).parent / "modules"))

from modules.gui_module import MirasGUI

def is_admin():
    """Windows'ta yönetici yetkisini kontrol et"""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except:
        return False

def main():
    """
    Uygulamanın ana giriş noktası
    """
    # Yönetici yetkisi kontrolü (sadece Windows için)
    if sys.platform == "win32" and not is_admin():
        print("=" * 80)
        print("⚠️  YÖNETİCİ YETKİSİ GEREKLİ!")
        print("=" * 80)
        print("\n🔴 MİRAS ağ taraması için yönetici yetkisi gerektirir.")
        print("\n📋 Çözüm:")
        print("   1. PowerShell'i 'Yönetici olarak çalıştır' ile açın")
        print("   2. Şu komutları çalıştırın:")
        print(f"      cd '{os.getcwd()}'")
        print("      .\\venv\\Scripts\\python.exe main.py")
        print("\n⚡ VEYA Visual Studio Code'u yönetici olarak çalıştırın")
        print("\n❌ Program kapatılıyor...\n")
        input("Devam etmek için Enter'a basın...")
        sys.exit(1)
    
    print("=" * 60)
    print("MİRAS - Modül İnceleme ve Raporlama Aracı Sistemi")
    print("Ağ ve Kablosuz Güvenlik Analiz Yazılımı")
    print("=" * 60)
    print("\n⚠️  ETİK KULLANIM UYARISI:")
    print("Bu araç sadece yetki sahibi olduğunuz sistemlerde kullanılmalıdır.")
    print("İzinsiz ağ taraması yasalara aykırıdır ve suçtur.")
    
    if is_admin():
        print("\n✅ Yönetici yetkisi ile çalışıyor")
    
    print("=" * 60)
    
    # GUI uygulamasını başlat
    app = MirasGUI()
    app.run()

if __name__ == "__main__":
    main()
