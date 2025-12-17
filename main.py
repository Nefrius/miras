"""
MİRAS - Modül İnceleme ve Raporlama Aracı Sistemi
Ağ ve Kablosuz Güvenlik Analiz Yazılımı

Ana Uygulama Giriş Noktası
"""

import sys
import os
from pathlib import Path

# Modül yollarını ekle
sys.path.insert(0, str(Path(__file__).parent / "modules"))

from modules.gui_module import MirasGUI

def main():
    """
    Uygulamanın ana giriş noktası
    """
    print("=" * 60)
    print("MİRAS - Modül İnceleme ve Raporlama Aracı Sistemi")
    print("Ağ ve Kablosuz Güvenlik Analiz Yazılımı")
    print("=" * 60)
    print("\n⚠️  ETİK KULLANIM UYARISI:")
    print("Bu araç sadece yetki sahibi olduğunuz sistemlerde kullanılmalıdır.")
    print("İzinsiz ağ taraması yasalara aykırıdır ve suçtur.")
    print("=" * 60)
    
    # GUI uygulamasını başlat
    app = MirasGUI()
    app.run()

if __name__ == "__main__":
    main()
