"""
MİRAS GUI Modülü
CustomTkinter ile Modern Arayüz
"""

import customtkinter as ctk
from tkinter import ttk, scrolledtext
import threading
from datetime import datetime
from typing import Callable, Optional
import json

# Modülleri import et
from network_scanner import NetworkScanner
from wifi_analyzer import WiFiAnalyzer
from risk_analyzer import RiskAnalyzer
from report_generator import ReportGenerator


class MirasGUI:
    """
    MİRAS uygulaması için ana GUI sınıfı
    """
    
    def __init__(self):
        """GUI bileşenlerini başlat"""
        # Tema ayarları
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")
        
        # Ana pencere
        self.root = ctk.CTk()
        self.root.title("MİRAS - Modül İnceleme ve Raporlama Aracı Sistemi")
        self.root.geometry("1400x900")
        
        # Modülleri başlat
        self.network_scanner = NetworkScanner()
        self.wifi_analyzer = WiFiAnalyzer()
        self.risk_analyzer = RiskAnalyzer()
        self.report_generator = ReportGenerator()
        
        # Veri depolama
        self.scan_results = []
        self.wifi_results = []
        self.is_scanning = False
        
        # GUI bileşenlerini oluştur
        self._create_widgets()
        
    def _create_widgets(self):
        """Tüm GUI bileşenlerini oluştur"""
        # Sol panel - Kontroller
        self.left_frame = ctk.CTkFrame(self.root, width=300)
        self.left_frame.pack(side="left", fill="y", padx=10, pady=10)
        
        # Logo ve başlık
        title_label = ctk.CTkLabel(
            self.left_frame,
            text="MİRAS\nGüvenlik Analiz Sistemi",
            font=ctk.CTkFont(size=20, weight="bold")
        )
        title_label.pack(pady=20)
        
        # Tarama modları
        self._create_scan_controls()
        
        # Sağ panel - Ana içerik
        self.right_frame = ctk.CTkFrame(self.root)
        self.right_frame.pack(side="right", fill="both", expand=True, padx=10, pady=10)
        
        # Notebook (sekmeler)
        self.notebook = ctk.CTkTabview(self.right_frame)
        self.notebook.pack(fill="both", expand=True, padx=5, pady=5)
        
        # Sekmeler
        self.notebook.add("Ağ Tarama")
        self.notebook.add("WiFi Analiz")
        self.notebook.add("Risk Analizi")
        self.notebook.add("Raporlar")
        self.notebook.add("Log")
        
        # Her sekme için içerik oluştur
        self._create_network_tab()
        self._create_wifi_tab()
        self._create_risk_tab()
        self._create_reports_tab()
        self._create_log_tab()
        
    def _create_scan_controls(self):
        """Tarama kontrol panelini oluştur"""
        controls_frame = ctk.CTkFrame(self.left_frame)
        controls_frame.pack(fill="x", padx=10, pady=10)
        
        # Hedef IP aralığı
        ctk.CTkLabel(controls_frame, text="Hedef IP/Ağ:").pack(pady=5)
        
        # IP seçenekleri için combobox benzeri yapı
        ip_frame = ctk.CTkFrame(controls_frame)
        ip_frame.pack(fill="x", padx=10, pady=5)
        
        # Yerel ağı otomatik tespit et
        local_ip = self._get_local_network()
        
        self.target_entry = ctk.CTkEntry(ip_frame, placeholder_text=local_ip)
        self.target_entry.pack(side="left", fill="x", expand=True, padx=(0, 5))
        self.target_entry.insert(0, local_ip)
        
        # Hızlı seçim dropdown
        self.quick_ip = ctk.CTkOptionMenu(
            ip_frame,
            values=["Yerel Ağ", "Localhost", "Özel Gir"],
            command=self._on_ip_preset_change,
            width=100
        )
        self.quick_ip.pack(side="right")
        
        # Tarama modu seçimi
        ctk.CTkLabel(controls_frame, text="Tarama Modu:").pack(pady=5)
        self.scan_mode = ctk.CTkOptionMenu(
            controls_frame,
            values=["Hızlı Tarama", "Detaylı Tarama", "Stealth Tarama", "Agresif Tarama"]
        )
        self.scan_mode.pack(fill="x", padx=10, pady=5)
        self.scan_mode.set("Hızlı Tarama")
        
        # Port aralığı
        ctk.CTkLabel(controls_frame, text="Port Aralığı:").pack(pady=5)
        
        port_frame = ctk.CTkFrame(controls_frame)
        port_frame.pack(fill="x", padx=10, pady=5)
        
        self.port_entry = ctk.CTkEntry(port_frame, placeholder_text="1-100")
        self.port_entry.pack(side="left", fill="x", expand=True, padx=(0, 5))
        self.port_entry.insert(0, "1-100")
        
        # Port preset dropdown
        self.port_preset = ctk.CTkOptionMenu(
            port_frame,
            values=["Çok Hızlı (1-100)", "Yaygın (1-1000)", "Genişletilmiş (1-10000)", "Tam Tarama (1-65535)", "Özel"],
            command=self._on_port_preset_change,
            width=120
        )
        self.port_preset.pack(side="right")
        self.port_preset.set("Çok Hızlı (1-100)")
        
        # Ağ Tarama butonu
        self.scan_button = ctk.CTkButton(
            controls_frame,
            text="Ağ Taramasını Başlat",
            command=self.start_network_scan,
            fg_color="#2ecc71",
            hover_color="#27ae60"
        )
        self.scan_button.pack(fill="x", padx=10, pady=10)
        
        # WiFi Tarama butonu
        self.wifi_button = ctk.CTkButton(
            controls_frame,
            text="WiFi Taramasını Başlat",
            command=self.start_wifi_scan,
            fg_color="#3498db",
            hover_color="#2980b9"
        )
        self.wifi_button.pack(fill="x", padx=10, pady=5)
        
        # Taramayı Durdur butonu
        self.stop_button = ctk.CTkButton(
            controls_frame,
            text="Taramayı Durdur",
            command=self.stop_scan,
            fg_color="#e74c3c",
            hover_color="#c0392b",
            state="disabled"
        )
        self.stop_button.pack(fill="x", padx=10, pady=5)
        
        # İlerleme çubuğu
        self.progress = ctk.CTkProgressBar(controls_frame)
        self.progress.pack(fill="x", padx=10, pady=10)
        self.progress.set(0)
        
        # Durum etiketi
        self.status_label = ctk.CTkLabel(
            controls_frame,
            text="Hazır",
            text_color="#95a5a6"
        )
        self.status_label.pack(pady=5)
        
        # Performans bilgisi
        perf_label = ctk.CTkLabel(
            controls_frame,
            text="⚡ Paralel tarama: 5-20x daha hızlı",
            text_color="#27ae60",
            font=ctk.CTkFont(size=10)
        )
        perf_label.pack(pady=2)
        
        # Bilgi butonu
        info_button = ctk.CTkButton(
            controls_frame,
            text="ℹ️ Terimler Sözlüğü",
            command=self._show_glossary,
            fg_color="#34495e",
            hover_color="#2c3e50",
            height=30
        )
        info_button.pack(fill="x", padx=10, pady=10)
        
    def _create_network_tab(self):
        """Ağ tarama sekmesini oluştur"""
        tab = self.notebook.tab("Ağ Tarama")
        
        # Üst bilgi çubuğu
        info_bar = ctk.CTkFrame(tab)
        info_bar.pack(fill="x", padx=5, pady=5)
        
        self.network_stats_label = ctk.CTkLabel(
            info_bar,
            text="🌐 Ağ İstatistikleri: Henüz tarama yapılmadı",
            font=("Consolas", 12, "bold")
        )
        self.network_stats_label.pack(side="left", padx=10, pady=5)
        
        self.device_changes_label = ctk.CTkLabel(
            info_bar,
            text="",
            font=("Consolas", 11),
            text_color="orange"
        )
        self.device_changes_label.pack(side="right", padx=10, pady=5)
        
        # Sonuçlar tablosu
        columns = ("IP", "Hostname", "MAC", "Üretici", "Cihaz Tipi", "Durum", "Açık Portlar", "Servisler")
        self.network_tree = ttk.Treeview(tab, columns=columns, show="tree headings", height=20)
        
        # Sütun başlıkları
        self.network_tree.heading("#0", text="ID")
        self.network_tree.column("#0", width=50)
        
        for col in columns:
            self.network_tree.heading(col, text=col)
            if col == "IP":
                self.network_tree.column(col, width=120)
            elif col == "MAC":
                self.network_tree.column(col, width=130)
            elif col == "Üretici":
                self.network_tree.column(col, width=120)
            elif col == "Cihaz Tipi":
                self.network_tree.column(col, width=150)
            else:
                self.network_tree.column(col, width=150)
        
        # Scrollbar
        scrollbar = ttk.Scrollbar(tab, orient="vertical", command=self.network_tree.yview)
        self.network_tree.configure(yscrollcommand=scrollbar.set)
        
        self.network_tree.pack(side="left", fill="both", expand=True, padx=5, pady=5)
        scrollbar.pack(side="right", fill="y")
        
    def _create_wifi_tab(self):
        """WiFi analiz sekmesini oluştur"""
        tab = self.notebook.tab("WiFi Analiz")
        
        # Sonuçlar tablosu
        columns = ("SSID", "BSSID", "Sinyal (%)", "Kanal", "Güvenlik", "Şifreleme", "Risk")
        self.wifi_tree = ttk.Treeview(tab, columns=columns, show="tree headings", height=20)
        
        # Sütun başlıkları
        self.wifi_tree.heading("#0", text="ID")
        self.wifi_tree.column("#0", width=50)
        
        for col in columns:
            self.wifi_tree.heading(col, text=col)
            self.wifi_tree.column(col, width=150)
        
        # Scrollbar
        scrollbar = ttk.Scrollbar(tab, orient="vertical", command=self.wifi_tree.yview)
        self.wifi_tree.configure(yscrollcommand=scrollbar.set)
        
        self.wifi_tree.pack(side="left", fill="both", expand=True, padx=5, pady=5)
        scrollbar.pack(side="right", fill="y")
        
    def _create_risk_tab(self):
        """Risk analizi sekmesini oluştur"""
        tab = self.notebook.tab("Risk Analizi")
        
        # Üst bilgi paneli
        info_frame = ctk.CTkFrame(tab)
        info_frame.pack(fill="x", padx=5, pady=5)
        
        # Risk istatistikleri
        self.risk_stats = ctk.CTkLabel(
            info_frame,
            text="Risk İstatistikleri: Kritik: 0 | Yüksek: 0 | Orta: 0 | Düşük: 0",
            font=ctk.CTkFont(size=14, weight="bold")
        )
        self.risk_stats.pack(pady=10)
        
        # Risk tablosu
        columns = ("Bulgu", "Risk Seviyesi", "Etkilenen", "CVE/Referans", "Çözüm")
        self.risk_tree = ttk.Treeview(tab, columns=columns, show="tree headings", height=18)
        
        # Sütun başlıkları
        self.risk_tree.heading("#0", text="ID")
        self.risk_tree.column("#0", width=50)
        
        for col in columns:
            self.risk_tree.heading(col, text=col)
            self.risk_tree.column(col, width=200)
        
        # Scrollbar
        scrollbar = ttk.Scrollbar(tab, orient="vertical", command=self.risk_tree.yview)
        self.risk_tree.configure(yscrollcommand=scrollbar.set)
        
        self.risk_tree.pack(side="left", fill="both", expand=True, padx=5, pady=5)
        scrollbar.pack(side="right", fill="y")
        
    def _create_reports_tab(self):
        """Raporlar sekmesini oluştur"""
        tab = self.notebook.tab("Raporlar")
        
        # Rapor oluşturma kontrolleri
        control_frame = ctk.CTkFrame(tab)
        control_frame.pack(fill="x", padx=5, pady=5)
        
        ctk.CTkLabel(control_frame, text="Rapor Türü:").pack(side="left", padx=10)
        
        self.report_type = ctk.CTkOptionMenu(
            control_frame,
            values=["PDF Rapor", "HTML Rapor", "JSON Veri", "Excel Rapor"]
        )
        self.report_type.pack(side="left", padx=10)
        
        generate_btn = ctk.CTkButton(
            control_frame,
            text="Rapor Oluştur",
            command=self.generate_report,
            fg_color="#9b59b6",
            hover_color="#8e44ad"
        )
        generate_btn.pack(side="left", padx=10)
        
        # Rapor önizleme alanı
        preview_frame = ctk.CTkFrame(tab)
        preview_frame.pack(fill="both", expand=True, padx=5, pady=5)
        
        ctk.CTkLabel(preview_frame, text="Rapor Önizleme:", font=ctk.CTkFont(size=14, weight="bold")).pack(pady=5)
        
        self.report_preview = scrolledtext.ScrolledText(
            preview_frame,
            wrap="word",
            bg="#2b2b2b",
            fg="#ffffff",
            font=("Consolas", 10)
        )
        self.report_preview.pack(fill="both", expand=True, padx=5, pady=5)
        
    def _create_log_tab(self):
        """Log sekmesini oluştur"""
        tab = self.notebook.tab("Log")
        
        # Log kontrolleri
        control_frame = ctk.CTkFrame(tab)
        control_frame.pack(fill="x", padx=5, pady=5)
        
        clear_btn = ctk.CTkButton(
            control_frame,
            text="Logları Temizle",
            command=self.clear_logs,
            fg_color="#e67e22",
            hover_color="#d35400"
        )
        clear_btn.pack(side="left", padx=10)
        
        # Log seviyesi filtresi
        ctk.CTkLabel(control_frame, text="Log Seviyesi:").pack(side="left", padx=10)
        self.log_level = ctk.CTkOptionMenu(
            control_frame,
            values=["Tümü", "BİLGİ", "UYARI", "HATA", "KRİTİK"]
        )
        self.log_level.pack(side="left", padx=10)
        
        # Log alanı
        self.log_text = scrolledtext.ScrolledText(
            tab,
            wrap="word",
            bg="#1e1e1e",
            fg="#00ff00",
            font=("Consolas", 9)
        )
        self.log_text.pack(fill="both", expand=True, padx=5, pady=5)
        
        # İlk log mesajı
        self.add_log("INFO", "MİRAS başlatıldı. Sistem hazır.")
        
    def add_log(self, level: str, message: str):
        """Log mesajı ekle"""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        log_entry = f"[{timestamp}] [{level}] {message}\n"
        
        self.log_text.insert("end", log_entry)
        self.log_text.see("end")
        
        # Renklendirme
        if level == "HATA" or level == "KRİTİK":
            # Kırmızı renk için tag
            start_idx = self.log_text.index("end-2l")
            end_idx = self.log_text.index("end-1l")
            self.log_text.tag_add("error", start_idx, end_idx)
            self.log_text.tag_config("error", foreground="#e74c3c")
        elif level == "UYARI":
            start_idx = self.log_text.index("end-2l")
            end_idx = self.log_text.index("end-1l")
            self.log_text.tag_add("warning", start_idx, end_idx)
            self.log_text.tag_config("warning", foreground="#f39c12")
            
    def start_network_scan(self):
        """Ağ taramasını başlat"""
        target = self.target_entry.get()
        if not target:
            self.add_log("HATA", "Hedef IP/ağ adresi girilmedi!")
            return
        
        self.is_scanning = True
        self.scan_button.configure(state="disabled")
        self.stop_button.configure(state="normal")
        self.status_label.configure(text="Tarama devam ediyor...")
        self.progress.set(0)
        
        self.add_log("BİLGİ", f"Ağ taraması başlatıldı: {target}")
        
        # Thread'de taramayı başlat
        scan_thread = threading.Thread(
            target=self._perform_network_scan,
            args=(target,)
        )
        scan_thread.daemon = True
        scan_thread.start()
        
    def _perform_network_scan(self, target: str):
        """Ağ taramasını gerçekleştir"""
        try:
            # Port aralığını al
            port_range = self.port_entry.get() or "1-1000"
            scan_mode = self.scan_mode.get()
            
            self.add_log("BİLGİ", f"Tarama modu: {scan_mode}, Port aralığı: {port_range}")
            
            # Taramayı başlat
            results = self.network_scanner.scan(
                target,
                port_range,
                scan_mode,
                progress_callback=self.update_progress
            )
            
            # Sonuçları tabloya ekle
            self.scan_results = results
            self.root.after(0, self._update_network_table, results)
            
            # Risk analizi yap
            self.root.after(0, self._perform_risk_analysis)
            
            self.add_log("BİLGİ", f"Tarama tamamlandı. {len(results)} cihaz bulundu.")
            
        except Exception as e:
            self.add_log("HATA", f"Tarama hatası: {str(e)}")
        finally:
            self.root.after(0, self._scan_completed)
            
    def start_wifi_scan(self):
        """WiFi taramasını başlat"""
        self.is_scanning = True
        self.wifi_button.configure(state="disabled")
        self.stop_button.configure(state="normal")
        self.status_label.configure(text="WiFi taranıyor...")
        
        self.add_log("BİLGİ", "WiFi taraması başlatıldı")
        
        # Thread'de taramayı başlat
        scan_thread = threading.Thread(target=self._perform_wifi_scan)
        scan_thread.daemon = True
        scan_thread.start()
        
    def _perform_wifi_scan(self):
        """WiFi taramasını gerçekleştir"""
        try:
            results = self.wifi_analyzer.scan(progress_callback=self.update_progress)
            
            self.wifi_results = results
            self.root.after(0, self._update_wifi_table, results)
            
            self.add_log("BİLGİ", f"WiFi taraması tamamlandı. {len(results)} ağ bulundu.")
            
        except Exception as e:
            self.add_log("HATA", f"WiFi tarama hatası: {str(e)}")
        finally:
            self.root.after(0, self._scan_completed)
            
    def stop_scan(self):
        """Taramayı durdur"""
        self.is_scanning = False
        self.network_scanner.stop()
        self.wifi_analyzer.stop()
        self.add_log("UYARI", "Tarama kullanıcı tarafından durduruldu")
        self._scan_completed()
        
    def _scan_completed(self):
        """Tarama tamamlandığında çağrılır"""
        self.scan_button.configure(state="normal")
        self.wifi_button.configure(state="normal")
        self.stop_button.configure(state="disabled")
        self.status_label.configure(text="Hazır")
        self.progress.set(1)
        
    def update_progress(self, value: float):
        """İlerleme çubuğunu güncelle"""
        self.root.after(0, self.progress.set, value)
        
    def _update_network_table(self, results: list):
        """Ağ tarama sonuçlarını tabloya ekle"""
        # Mevcut verileri temizle
        for item in self.network_tree.get_children():
            self.network_tree.delete(item)
        
        # İstatistikleri güncelle
        stats = self.network_scanner.get_network_statistics()
        changes = self.network_scanner.get_device_changes()
        
        # İstatistik çubuğunu güncelle
        stats_text = f"📊 {stats['total_devices']} cihaz | "
        stats_text += f"🔓 {stats['open_ports_count']} port | "
        stats_text += f"⚠️ {stats['vulnerable_count']} zafiyet"
        self.network_stats_label.configure(text=stats_text)
        
        # Değişiklikleri göster
        if changes['new_devices']:
            change_text = f"✨ {len(changes['new_devices'])} yeni cihaz"
            self.device_changes_label.configure(text=change_text, text_color="lightgreen")
        elif changes['offline_devices']:
            change_text = f"📴 {len(changes['offline_devices'])} çevrimdışı"
            self.device_changes_label.configure(text=change_text, text_color="orange")
        
        # Yeni sonuçları ekle
        for idx, result in enumerate(results, 1):
            connection_icon = "🆕" if result.get("connection_status") == "Yeni Cihaz" else ""
            
            self.network_tree.insert(
                "",
                "end",
                text=str(idx),
                values=(
                    result.get("ip", "N/A"),
                    result.get("hostname", "N/A"),
                    result.get("mac", "N/A"),
                    result.get("vendor", "Bilinmiyor"),
                    f"{connection_icon} {result.get('device_type', 'Bilinmiyor')}",
                    result.get("status", "N/A"),
                    ", ".join(map(str, result.get("ports", [])[:5])) + ("..." if len(result.get("ports", [])) > 5 else ""),
                    ", ".join(result.get("services", [])[:3]) + ("..." if len(result.get("services", [])) > 3 else "")
                )
            )
            
    def _update_wifi_table(self, results: list):
        """WiFi sonuçlarını tabloya ekle"""
        # Mevcut verileri temizle
        for item in self.wifi_tree.get_children():
            self.wifi_tree.delete(item)
        
        # Yeni sonuçları ekle
        for idx, result in enumerate(results, 1):
            self.wifi_tree.insert(
                "",
                "end",
                text=str(idx),
                values=(
                    result.get("ssid", "N/A"),
                    result.get("bssid", "N/A"),
                    f"{result.get('signal', 0)}%",
                    result.get("channel", "N/A"),
                    result.get("security", "N/A"),
                    result.get("encryption", "N/A"),
                    result.get("risk_level", "N/A")
                )
            )
            
    def _perform_risk_analysis(self):
        """Risk analizini gerçekleştir"""
        if not self.scan_results:
            return
        
        self.add_log("BİLGİ", "Risk analizi başlatıldı")
        
        # Risk analizini yap
        risks = self.risk_analyzer.analyze(self.scan_results, self.wifi_results)
        
        # Tabloyu güncelle
        self._update_risk_table(risks)
        
        # İstatistikleri güncelle
        stats = self.risk_analyzer.get_statistics()
        self.risk_stats.configure(
            text=f"Risk İstatistikleri: Kritik: {stats['critical']} | "
                 f"Yüksek: {stats['high']} | Orta: {stats['medium']} | Düşük: {stats['low']}"
        )
        
        self.add_log("BİLGİ", f"Risk analizi tamamlandı. {len(risks)} bulgu tespit edildi.")
        
    def _update_risk_table(self, risks: list):
        """Risk tablosunu güncelle"""
        # Mevcut verileri temizle
        for item in self.risk_tree.get_children():
            self.risk_tree.delete(item)
        
        # Yeni riskleri ekle
        for idx, risk in enumerate(risks, 1):
            self.risk_tree.insert(
                "",
                "end",
                text=str(idx),
                values=(
                    risk.get("finding", "N/A"),
                    risk.get("risk_level", "N/A"),
                    risk.get("affected", "N/A"),
                    risk.get("reference", "N/A"),
                    risk.get("solution", "N/A")[:50] + "..."
                )
            )
            
    def generate_report(self):
        """Rapor oluştur"""
        report_type = self.report_type.get()
        self.add_log("BİLGİ", f"{report_type} oluşturuluyor...")
        
        try:
            # Risk analizi verilerini al
            risks = self.risk_analyzer.get_all_findings()
            
            # Rapor oluştur
            report_path = self.report_generator.generate(
                scan_results=self.scan_results,
                wifi_results=self.wifi_results,
                risk_findings=risks,
                report_type=report_type
            )
            
            # Önizleme göster
            preview_text = self.report_generator.get_preview()
            self.report_preview.delete(1.0, "end")
            self.report_preview.insert(1.0, preview_text)
            
            self.add_log("BİLGİ", f"Rapor oluşturuldu: {report_path}")
            
        except Exception as e:
            self.add_log("HATA", f"Rapor oluşturma hatası: {str(e)}")
            
    def clear_logs(self):
        """Logları temizle"""
        self.log_text.delete(1.0, "end")
        self.add_log("BİLGİ", "Loglar temizlendi")
        
    def _get_local_network(self):
        """Yerel ağ aralığını otomatik tespit et"""
        try:
            import socket
            hostname = socket.gethostname()
            local_ip = socket.gethostbyname(hostname)
            
            # IP'nin ilk 3 oktetini al
            parts = local_ip.split('.')
            if len(parts) == 4:
                return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
        except:
            pass
        return "192.168.1.0/24"
        
    def _on_ip_preset_change(self, choice):
        """IP preset seçimi değiştiğinde"""
        if choice == "Localhost":
            self.target_entry.delete(0, "end")
            self.target_entry.insert(0, "127.0.0.1")
        elif choice == "Yerel Ağ":
            self.target_entry.delete(0, "end")
            self.target_entry.insert(0, self._get_local_network())
        elif choice == "Özel Gir":
            self.target_entry.delete(0, "end")
            self.target_entry.focus()
            
    def _on_port_preset_change(self, choice):
        """Port preset seçimi değiştiğinde"""
        port_ranges = {
            "Çok Hızlı (1-100)": "1-100",
            "Yaygın (1-1000)": "1-1000",
            "Genişletilmiş (1-10000)": "1-10000",
            "Tam Tarama (1-65535)": "1-65535",
            "Özel": ""
        }
        
        port_range = port_ranges.get(choice, "1-100")
        self.port_entry.delete(0, "end")
        if port_range:
            self.port_entry.insert(0, port_range)
        else:
            self.port_entry.focus()
            
    def _show_glossary(self):
        """Terimler sözlüğü penceresini göster"""
        glossary_window = ctk.CTkToplevel(self.root)
        glossary_window.title("Terimler Sözlüğü")
        glossary_window.geometry("700x600")
        
        # Başlık
        title = ctk.CTkLabel(
            glossary_window,
            text="🔍 Güvenlik Terimleri Sözlüğü",
            font=ctk.CTkFont(size=18, weight="bold")
        )
        title.pack(pady=20)
        
        # Scrollable frame
        scroll_frame = ctk.CTkScrollableFrame(glossary_window)
        scroll_frame.pack(fill="both", expand=True, padx=20, pady=(0, 20))
        
        # Terimler
        terms = {
            "Paralel Tarama": 
                "MİRAS, aynı anda 20 IP'yi kontrol eder ve 5 aktif hostu detaylı tarar. Bu sayede tarama 5-20 kat daha hızlıdır.",
            
            "Host Keşfi": 
                "Önce tüm IP'ler hızlıca taranır (ARP/TCP ping). Sadece aktif hostlar detaylı taranır. Bu iki aşamalı sistem çok daha hızlıdır.",
            
            "BSSID (Basic Service Set Identifier)": 
                "WiFi erişim noktasının benzersiz MAC adresidir. Her router'ın kendine özgü BSSID'si vardır.",
            
            "SSID (Service Set Identifier)": 
                "WiFi ağının görünen adıdır. Örneğin 'EvimWiFi' veya 'OfficeNetwork'.",
            
            "WPA2-PSK (Wi-Fi Protected Access 2 - Pre-Shared Key)": 
                "WiFi şifreleme standardıdır. PSK, önceden paylaşılan anahtar (şifre) kullanıldığını gösterir. Ev ve küçük işletmeler için yaygın kullanılır.",
            
            "WPA3": 
                "En yeni ve en güvenli WiFi şifreleme standardıdır. WPA2'den daha güvenlidir ve brute-force saldırılarına karşı daha dirençlidir.",
            
            "WEP (Wired Equivalent Privacy)": 
                "Eski ve güvensiz WiFi şifreleme protokolüdür. Dakikalar içinde kırılabilir. Kesinlikle kullanılmamalıdır.",
            
            "CCMP (Counter Mode with Cipher Block Chaining Message Authentication Code Protocol)": 
                "WPA2'de kullanılan güçlü şifreleme algoritmasıdır. AES (Advanced Encryption Standard) tabanlıdır.",
            
            "TKIP (Temporal Key Integrity Protocol)": 
                "WPA'da kullanılan eski şifreleme protokolüdür. CCMP'den daha zayıftır.",
            
            "Kanal (Channel)": 
                "WiFi sinyallerinin iletildiği frekans aralığıdır. 2.4 GHz bandında 1-14, 5 GHz bandında ise daha fazla kanal vardır.",
            
            "Sinyal Gücü": 
                "WiFi sinyalinin gücünü yüzde olarak gösterir. %70 ve üzeri güçlü, %30-70 orta, %30 altı zayıf kabul edilir.",
            
            "MAC Adresi": 
                "Ağ cihazlarının benzersiz fiziksel adresidir. Örnek: 00:11:22:33:44:55",
            
            "Port": 
                "Bilgisayardaki servislerin dinlediği sanal kapılardır. Örneğin HTTP 80, HTTPS 443 portunu kullanır.",
            
            "CVE (Common Vulnerabilities and Exposures)": 
                "Herkese açık güvenlik açıklarının standart isimlendirme sistemidir. Örnek: CVE-2017-0144 (EternalBlue)",
            
            "OWASP Top 10": 
                "Web uygulama güvenliğindeki en kritik 10 riski listeleyen standarttır.",
            
            "Nmap": 
                "Ağ tarama ve güvenlik denetimi için kullanılan açık kaynaklı araçtır.",
            
            "Stealth Tarama": 
                "SYN paketleri kullanarak tespit edilmeden yapılan port taramasıdır.",
            
            "Hostname": 
                "Bir cihazın ağdaki ismidir. IP adresinin okunabilir karşılığıdır.",
            
            "Localhost": 
                "Kendi bilgisayarınızı ifade eder. IP adresi: 127.0.0.1",
            
            "CIDR Notasyonu (örn: /24)": 
                "Ağ aralığını belirtir. /24 = 256 IP adresi (192.168.1.0 - 192.168.1.255)",
            
            "Rogue AP (Sahte Erişim Noktası)": 
                "Saldırganların kurduğu sahte WiFi ağıdır. Yasal ağa benzer isim kullanabilir.",
            
            "Brute-Force Saldırısı": 
                "Şifre kırma yöntemidir. Tüm olası kombinasyonları dener.",
            
            "Man-in-the-Middle (MITM)": 
                "İki taraf arasındaki iletişimi dinleme/değiştirme saldırısıdır.",
            
            "MAC Vendor (OUI)": 
                "MAC adresinin ilk 3 byte'ı cihazın üreticisini gösterir. Örneğin Apple, Samsung, TP-Link.",
            
            "Cihaz Profilleme": 
                "IP, MAC, açık portlar ve servislerden cihaz tipini (telefon, router, PC) tahmin etme.",
            
            "Cihaz Geçmişi": 
                "Ağa bağlanan cihazların ilk ve son görülme zamanlarını kaydetme sistemi.",
            
            "Yeni Cihaz 🆕": 
                "İlk kez ağda tespit edilen cihaz. Yetkisiz erişim takibi için önemlidir.",
            
            "IoT Cihaz 💡": 
                "İnternete bağlı akıllı cihazlar: akıllı ampul, kamera, termostat gibi.",
            
            "NAS 💾": 
                "Ağa bağlı depolama cihazı. Dosya paylaşımı ve yedekleme için kullanılır.",
            
            "Gateway 🌐": 
                "Ağ trafiğini yönlendiren ana cihaz. Genellikle router/modem kombinasyonu."
        }
        
        # Her terimi ekle
        for term, definition in terms.items():
            # Terim frame
            term_frame = ctk.CTkFrame(scroll_frame, fg_color="#2b2b2b")
            term_frame.pack(fill="x", pady=10, padx=10)
            
            # Terim başlığı
            term_label = ctk.CTkLabel(
                term_frame,
                text=f"📌 {term}",
                font=ctk.CTkFont(size=13, weight="bold"),
                anchor="w",
                text_color="#3498db"
            )
            term_label.pack(fill="x", padx=15, pady=(10, 5))
            
            # Açıklama
            def_label = ctk.CTkLabel(
                term_frame,
                text=definition,
                font=ctk.CTkFont(size=11),
                anchor="w",
                wraplength=600,
                justify="left"
            )
            def_label.pack(fill="x", padx=15, pady=(0, 10))
        
        # Kapat butonu
        close_btn = ctk.CTkButton(
            glossary_window,
            text="Kapat",
            command=glossary_window.destroy,
            fg_color="#e74c3c",
            hover_color="#c0392b"
        )
        close_btn.pack(pady=10)
        
    def run(self):
        """Uygulamayı çalıştır"""
        self.root.mainloop()

