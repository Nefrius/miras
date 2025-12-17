"""
MİRAS Başlangıç Kılavuzu
Bu dosyayı çalıştırarak uygulamanın kurulumunu test edebilirsiniz
"""

import sys
import os

def check_python_version():
    """Python versiyonunu kontrol et"""
    version = sys.version_info
    print(f"Python versiyonu: {version.major}.{version.minor}.{version.micro}")
    
    if version.major < 3 or (version.major == 3 and version.minor < 8):
        print("❌ HATA: Python 3.8 veya üzeri gereklidir!")
        return False
    
    print("✅ Python versiyonu uygun")
    return True

def check_dependencies():
    """Gerekli kütüphaneleri kontrol et"""
    required = {
        "customtkinter": "GUI Framework",
        "nmap": "Port Tarama",
        "scapy": "Paket Analizi",
    }
    
    print("\n📦 Bağımlılık Kontrolü:")
    print("-" * 50)
    
    missing = []
    
    for package, description in required.items():
        try:
            __import__(package)
            print(f"✅ {package:<20} - {description}")
        except ImportError:
            print(f"❌ {package:<20} - {description} (EKSIK)")
            missing.append(package)
    
    if missing:
        print(f"\n⚠️  Eksik paketler: {', '.join(missing)}")
        print("\nYüklemek için:")
        print("pip install -r requirements.txt")
        return False
    
    return True

def check_nmap():
    """Nmap yüklü mü kontrol et"""
    import subprocess
    
    print("\n🔍 Nmap Kontrolü:")
    print("-" * 50)
    
    try:
        result = subprocess.run(
            ["nmap", "--version"],
            capture_output=True,
            text=True,
            timeout=5
        )
        
        if result.returncode == 0:
            version = result.stdout.split('\n')[0]
            print(f"✅ {version}")
            return True
        else:
            print("❌ Nmap bulunamadı")
            return False
            
    except FileNotFoundError:
        print("❌ Nmap sistem yolunda bulunamadı")
        print("\nKurulum:")
        print("Windows: https://nmap.org/download.html")
        print("Linux:   sudo apt-get install nmap")
        print("macOS:   brew install nmap")
        return False
    except Exception as e:
        print(f"❌ Hata: {e}")
        return False

def check_permissions():
    """Yönetici yetkilerini kontrol et"""
    import platform
    
    print("\n🔐 Yetki Kontrolü:")
    print("-" * 50)
    
    system = platform.system()
    
    if system == "Windows":
        try:
            import ctypes
            is_admin = ctypes.windll.shell32.IsUserAnAdmin()
            
            if is_admin:
                print("✅ Yönetici yetkisi mevcut")
                return True
            else:
                print("⚠️  Yönetici yetkisi gerekli (bazı özellikler için)")
                print("PowerShell'i 'Yönetici olarak çalıştır' seçeneği ile açın")
                return False
        except:
            print("⚠️  Yetki kontrolü yapılamadı")
            return False
    else:
        import os
        if os.geteuid() == 0:
            print("✅ Root yetkisi mevcut")
            return True
        else:
            print("⚠️  Root yetkisi gerekli (bazı özellikler için)")
            print("sudo python3 setup_check.py şeklinde çalıştırın")
            return False

def show_project_structure():
    """Proje yapısını göster"""
    print("\n📁 Proje Yapısı:")
    print("-" * 50)
    
    structure = """
    miras/
    ├── main.py                 # Ana uygulama
    ├── requirements.txt        # Bağımlılıklar
    ├── README.md              # Dokümantasyon
    ├── modules/               # Modüller
    │   ├── gui_module.py
    │   ├── network_scanner.py
    │   ├── wifi_analyzer.py
    │   ├── risk_analyzer.py
    │   └── report_generator.py
    ├── data/                  # Veri dosyaları
    │   └── vulnerabilities.json
    ├── reports/               # Raporlar
    └── assets/                # Kaynaklar
    """
    
    print(structure)

def main():
    """Ana kontrol fonksiyonu"""
    print("=" * 60)
    print("MİRAS - Modül İnceleme ve Raporlama Aracı Sistemi")
    print("Kurulum Kontrol ve Başlangıç Kılavuzu")
    print("=" * 60)
    
    checks = [
        ("Python Versiyonu", check_python_version),
        ("Bağımlılıklar", check_dependencies),
        ("Nmap Kurulumu", check_nmap),
        ("Yetki Seviyesi", check_permissions),
    ]
    
    results = []
    
    for name, check_func in checks:
        result = check_func()
        results.append((name, result))
    
    # Proje yapısını göster
    show_project_structure()
    
    # Özet
    print("\n" + "=" * 60)
    print("ÖZET")
    print("=" * 60)
    
    for name, result in results:
        status = "✅ TAMAM" if result else "❌ SORUN VAR"
        print(f"{name:<25} {status}")
    
    all_passed = all(result for _, result in results)
    
    if all_passed:
        print("\n🎉 Tüm kontroller başarılı!")
        print("\nUygulamayı başlatmak için:")
        print("python main.py")
    else:
        print("\n⚠️  Bazı sorunlar var. Lütfen yukarıdaki mesajları inceleyin.")
    
    print("\n" + "=" * 60)
    print("⚠️  ETİK KULLANIM UYARISI")
    print("=" * 60)
    print("Bu araç sadece yetki sahibi olduğunuz sistemlerde")
    print("kullanılmalıdır. İzinsiz tarama suçtur!")
    print("=" * 60)

if __name__ == "__main__":
    main()
