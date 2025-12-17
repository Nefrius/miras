"""
MİRAS Rapor Üretici Modülü
PDF ve HTML formatında güvenlik raporları oluşturur
"""

from datetime import datetime
from pathlib import Path
from typing import List, Dict, Optional
import json


class ReportGenerator:
    """
    Güvenlik analizi raporlarını üretir
    """
    
    def __init__(self):
        """Rapor üreticiyi başlat"""
        self.report_dir = Path(__file__).parent.parent / "reports"
        self.report_dir.mkdir(exist_ok=True)
        self.last_preview = ""
        
    def generate(self, scan_results: List[Dict], wifi_results: List[Dict],
                 risk_findings: List[Dict], report_type: str = "HTML Rapor") -> str:
        """
        Rapor oluştur
        
        Args:
            scan_results: Ağ tarama sonuçları
            wifi_results: WiFi tarama sonuçları
            risk_findings: Risk bulguları
            report_type: Rapor türü (PDF/HTML/JSON/Excel)
            
        Returns:
            Oluşturulan rapor dosya yolu
        """
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        
        if report_type == "PDF Rapor":
            return self._generate_pdf(scan_results, wifi_results, risk_findings, timestamp)
        elif report_type == "HTML Rapor":
            return self._generate_html(scan_results, wifi_results, risk_findings, timestamp)
        elif report_type == "JSON Veri":
            return self._generate_json(scan_results, wifi_results, risk_findings, timestamp)
        elif report_type == "Excel Rapor":
            return self._generate_excel(scan_results, wifi_results, risk_findings, timestamp)
        else:
            return self._generate_html(scan_results, wifi_results, risk_findings, timestamp)
            
    def _generate_html(self, scan_results: List[Dict], wifi_results: List[Dict],
                       risk_findings: List[Dict], timestamp: str) -> str:
        """
        HTML rapor oluştur
        
        Args:
            scan_results: Ağ tarama sonuçları
            wifi_results: WiFi sonuçları
            risk_findings: Risk bulguları
            timestamp: Zaman damgası
            
        Returns:
            Rapor dosya yolu
        """
        # İstatistikleri hesapla
        stats = self._calculate_statistics(scan_results, wifi_results, risk_findings)
        
        html_content = f"""
<!DOCTYPE html>
<html lang="tr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>MİRAS Güvenlik Analiz Raporu</title>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            padding: 20px;
        }}
        
        .container {{
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            border-radius: 15px;
            box-shadow: 0 10px 40px rgba(0,0,0,0.3);
            overflow: hidden;
        }}
        
        .header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 40px;
            text-align: center;
        }}
        
        .header h1 {{
            font-size: 2.5em;
            margin-bottom: 10px;
        }}
        
        .header .subtitle {{
            font-size: 1.2em;
            opacity: 0.9;
        }}
        
        .header .timestamp {{
            margin-top: 20px;
            font-size: 0.9em;
            opacity: 0.8;
        }}
        
        .content {{
            padding: 40px;
        }}
        
        .section {{
            margin-bottom: 40px;
        }}
        
        .section-title {{
            font-size: 1.8em;
            color: #333;
            border-bottom: 3px solid #667eea;
            padding-bottom: 10px;
            margin-bottom: 20px;
        }}
        
        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }}
        
        .stat-card {{
            padding: 25px;
            border-radius: 10px;
            color: white;
            text-align: center;
        }}
        
        .stat-card.critical {{
            background: linear-gradient(135deg, #e74c3c, #c0392b);
        }}
        
        .stat-card.high {{
            background: linear-gradient(135deg, #e67e22, #d35400);
        }}
        
        .stat-card.medium {{
            background: linear-gradient(135deg, #f39c12, #e67e22);
        }}
        
        .stat-card.low {{
            background: linear-gradient(135deg, #3498db, #2980b9);
        }}
        
        .stat-card.info {{
            background: linear-gradient(135deg, #1abc9c, #16a085);
        }}
        
        .stat-value {{
            font-size: 3em;
            font-weight: bold;
            margin: 10px 0;
        }}
        
        .stat-label {{
            font-size: 1.1em;
            opacity: 0.9;
        }}
        
        table {{
            width: 100%;
            border-collapse: collapse;
            margin-top: 20px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }}
        
        th {{
            background: #667eea;
            color: white;
            padding: 15px;
            text-align: left;
            font-weight: 600;
        }}
        
        td {{
            padding: 12px 15px;
            border-bottom: 1px solid #e0e0e0;
        }}
        
        tr:hover {{
            background: #f5f5f5;
        }}
        
        .risk-badge {{
            padding: 5px 15px;
            border-radius: 20px;
            font-weight: bold;
            font-size: 0.85em;
            display: inline-block;
        }}
        
        .risk-critical {{
            background: #e74c3c;
            color: white;
        }}
        
        .risk-high {{
            background: #e67e22;
            color: white;
        }}
        
        .risk-medium {{
            background: #f39c12;
            color: white;
        }}
        
        .risk-low {{
            background: #3498db;
            color: white;
        }}
        
        .footer {{
            background: #2c3e50;
            color: white;
            padding: 30px;
            text-align: center;
        }}
        
        .warning-box {{
            background: #fff3cd;
            border-left: 5px solid #ffc107;
            padding: 20px;
            margin: 20px 0;
            border-radius: 5px;
        }}
        
        .warning-box h3 {{
            color: #856404;
            margin-bottom: 10px;
        }}
        
        .summary-box {{
            background: #f8f9fa;
            padding: 25px;
            border-radius: 10px;
            margin: 20px 0;
        }}
        
        @media print {{
            body {{
                background: white;
                padding: 0;
            }}
            
            .container {{
                box-shadow: none;
            }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ MİRAS</h1>
            <div class="subtitle">Modül İnceleme ve Raporlama Aracı Sistemi</div>
            <div class="subtitle">Ağ ve Kablosuz Güvenlik Analiz Raporu</div>
            <div class="timestamp">Rapor Tarihi: {datetime.now().strftime("%d.%m.%Y %H:%M:%S")}</div>
        </div>
        
        <div class="content">
            <!-- Özet Bölümü -->
            <div class="section">
                <h2 class="section-title">📊 Yönetici Özeti</h2>
                <div class="stats-grid">
                    <div class="stat-card critical">
                        <div class="stat-label">Kritik Risk</div>
                        <div class="stat-value">{stats['critical']}</div>
                    </div>
                    <div class="stat-card high">
                        <div class="stat-label">Yüksek Risk</div>
                        <div class="stat-value">{stats['high']}</div>
                    </div>
                    <div class="stat-card medium">
                        <div class="stat-label">Orta Risk</div>
                        <div class="stat-value">{stats['medium']}</div>
                    </div>
                    <div class="stat-card low">
                        <div class="stat-label">Düşük Risk</div>
                        <div class="stat-value">{stats['low']}</div>
                    </div>
                </div>
                
                <div class="stats-grid">
                    <div class="stat-card info">
                        <div class="stat-label">Taranan Cihaz</div>
                        <div class="stat-value">{len(scan_results)}</div>
                    </div>
                    <div class="stat-card info">
                        <div class="stat-label">WiFi Ağı</div>
                        <div class="stat-value">{len(wifi_results)}</div>
                    </div>
                    <div class="stat-card info">
                        <div class="stat-label">Toplam Bulgu</div>
                        <div class="stat-value">{len(risk_findings)}</div>
                    </div>
                </div>
                
                <div class="summary-box">
                    <h3>🎯 Genel Değerlendirme</h3>
                    <p>{self._generate_executive_summary(stats)}</p>
                </div>
            </div>
            
            <!-- Etik Uyarı -->
            <div class="warning-box">
                <h3>⚠️ ETİK KULLANIM UYARISI</h3>
                <p>Bu rapor, yetkilendirilmiş güvenlik değerlendirmesi kapsamında oluşturulmuştur. 
                Buradaki bilgiler sadece sistem güvenliğini artırmak amacıyla kullanılmalıdır.</p>
            </div>
            
            <!-- Risk Bulguları -->
            <div class="section">
                <h2 class="section-title">🔍 Risk Bulguları</h2>
                {self._generate_findings_table_html(risk_findings)}
            </div>
            
            <!-- Ağ Tarama Sonuçları -->
            <div class="section">
                <h2 class="section-title">🌐 Ağ Tarama Sonuçları</h2>
                {self._generate_network_table_html(scan_results)}
            </div>
            
            <!-- WiFi Analiz Sonuçları -->
            <div class="section">
                <h2 class="section-title">📡 WiFi Analiz Sonuçları</h2>
                {self._generate_wifi_table_html(wifi_results)}
            </div>
            
            <!-- Öneriler -->
            <div class="section">
                <h2 class="section-title">💡 Genel Öneriler</h2>
                {self._generate_recommendations_html(risk_findings)}
            </div>
        </div>
        
        <div class="footer">
            <p><strong>MİRAS</strong> - Modül İnceleme ve Raporlama Aracı Sistemi</p>
            <p>Bu rapor otomatik olarak oluşturulmuştur.</p>
            <p style="margin-top: 10px; opacity: 0.8;">© 2025 - Tüm hakları saklıdır</p>
        </div>
    </div>
</body>
</html>
"""
        
        # Dosyayı kaydet
        filename = f"miras_report_{timestamp}.html"
        filepath = self.report_dir / filename
        
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        self.last_preview = self._generate_text_preview(scan_results, wifi_results, risk_findings)
        
        return str(filepath)
        
    def _generate_pdf(self, scan_results: List[Dict], wifi_results: List[Dict],
                      risk_findings: List[Dict], timestamp: str) -> str:
        """
        PDF rapor oluştur
        
        Not: PDF oluşturmak için önce HTML oluştur, sonra dönüştür
        """
        try:
            from weasyprint import HTML
            
            # Önce HTML oluştur
            html_path = self._generate_html(scan_results, wifi_results, risk_findings, timestamp)
            
            # PDF'e dönüştür
            filename = f"miras_report_{timestamp}.pdf"
            pdf_path = self.report_dir / filename
            
            HTML(html_path).write_pdf(pdf_path)
            
            return str(pdf_path)
            
        except ImportError:
            # WeasyPrint yüklü değilse HTML döndür
            return self._generate_html(scan_results, wifi_results, risk_findings, timestamp)
            
    def _generate_json(self, scan_results: List[Dict], wifi_results: List[Dict],
                       risk_findings: List[Dict], timestamp: str) -> str:
        """
        JSON veri raporu oluştur
        """
        data = {
            "metadata": {
                "timestamp": datetime.now().isoformat(),
                "report_type": "MİRAS Güvenlik Analizi",
                "version": "1.0"
            },
            "network_scan": scan_results,
            "wifi_scan": wifi_results,
            "risk_findings": risk_findings,
            "statistics": self._calculate_statistics(scan_results, wifi_results, risk_findings)
        }
        
        filename = f"miras_report_{timestamp}.json"
        filepath = self.report_dir / filename
        
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        
        self.last_preview = json.dumps(data, indent=2, ensure_ascii=False)
        
        return str(filepath)
        
    def _generate_excel(self, scan_results: List[Dict], wifi_results: List[Dict],
                        risk_findings: List[Dict], timestamp: str) -> str:
        """
        Excel rapor oluştur
        """
        try:
            import pandas as pd
            
            filename = f"miras_report_{timestamp}.xlsx"
            filepath = self.report_dir / filename
            
            with pd.ExcelWriter(filepath, engine='openpyxl') as writer:
                # Risk bulguları
                if risk_findings:
                    df_risks = pd.DataFrame(risk_findings)
                    df_risks.to_excel(writer, sheet_name='Risk Bulguları', index=False)
                
                # Ağ tarama
                if scan_results:
                    df_network = pd.DataFrame(scan_results)
                    df_network.to_excel(writer, sheet_name='Ağ Taraması', index=False)
                
                # WiFi
                if wifi_results:
                    df_wifi = pd.DataFrame(wifi_results)
                    df_wifi.to_excel(writer, sheet_name='WiFi Analizi', index=False)
                
                # İstatistikler
                stats = self._calculate_statistics(scan_results, wifi_results, risk_findings)
                df_stats = pd.DataFrame([stats])
                df_stats.to_excel(writer, sheet_name='İstatistikler', index=False)
            
            self.last_preview = "Excel raporu oluşturuldu."
            return str(filepath)
            
        except ImportError:
            # Pandas yüklü değilse JSON döndür
            return self._generate_json(scan_results, wifi_results, risk_findings, timestamp)
            
    def _calculate_statistics(self, scan_results: List[Dict], 
                              wifi_results: List[Dict],
                              risk_findings: List[Dict]) -> Dict:
        """İstatistikleri hesapla"""
        stats = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "total_hosts": len(scan_results),
            "total_wifi": len(wifi_results),
            "total_findings": len(risk_findings)
        }
        
        for finding in risk_findings:
            risk = finding.get("risk_level", "").upper()
            if risk == "KRİTİK":
                stats["critical"] += 1
            elif risk == "YÜKSEK":
                stats["high"] += 1
            elif risk == "ORTA":
                stats["medium"] += 1
            elif risk == "DÜŞÜK":
                stats["low"] += 1
        
        return stats
        
    def _generate_executive_summary(self, stats: Dict) -> str:
        """Yönetici özeti oluştur"""
        if stats["critical"] > 0:
            return (f"Güvenlik taramasında {stats['critical']} adet KRİTİK seviyede zafiyet tespit edilmiştir. "
                   f"Bu zafiyetler acil müdahale gerektirir ve sistemin güvenliğini ciddi şekilde tehdit etmektedir. "
                   f"Ek olarak {stats['high']} yüksek, {stats['medium']} orta ve {stats['low']} düşük riskli bulgu mevcuttur.")
        elif stats["high"] > 0:
            return (f"Sistemde {stats['high']} adet YÜKSEK riskli zafiyet bulunmuştur. "
                   f"Bu zafiyetler kısa sürede giderilmelidir. Toplamda {stats['total_findings']} bulgu tespit edilmiştir.")
        elif stats["medium"] > 0:
            return (f"Sistem genellikle güvenli olmakla birlikte {stats['medium']} adet ORTA riskli "
                   f"güvenlik iyileştirmesi yapılması önerilmektedir.")
        else:
            return "Güvenlik taramasında kritik veya yüksek seviyede risk tespit edilmemiştir. Sistem güvenli görünmektedir."
            
    def _generate_findings_table_html(self, findings: List[Dict]) -> str:
        """Risk bulguları tablosu HTML"""
        if not findings:
            return "<p>Bulgu tespit edilmedi.</p>"
        
        rows = ""
        for finding in findings:
            risk_class = finding.get("risk_level", "DÜŞÜK").lower().replace("i̇", "i")
            risk_classes = {
                "kritik": "critical",
                "yüksek": "high",
                "orta": "medium",
                "düşük": "low"
            }
            css_class = risk_classes.get(risk_class, "low")
            
            rows += f"""
            <tr>
                <td>{finding.get('finding', 'N/A')}</td>
                <td><span class="risk-badge risk-{css_class}">{finding.get('risk_level', 'N/A')}</span></td>
                <td>{finding.get('affected', 'N/A')}</td>
                <td>{finding.get('reference', 'N/A')}</td>
                <td>{finding.get('solution', 'N/A')}</td>
            </tr>
            """
        
        return f"""
        <table>
            <thead>
                <tr>
                    <th>Bulgu</th>
                    <th>Risk Seviyesi</th>
                    <th>Etkilenen</th>
                    <th>Referans</th>
                    <th>Çözüm Önerisi</th>
                </tr>
            </thead>
            <tbody>
                {rows}
            </tbody>
        </table>
        """
        
    def _generate_network_table_html(self, results: List[Dict]) -> str:
        """Ağ tarama tablosu HTML"""
        if not results:
            return "<p>Ağ taraması yapılmadı.</p>"
        
        rows = ""
        for host in results:
            ports_str = ", ".join(map(str, host.get("ports", [])))
            services_str = ", ".join(host.get("services", []))
            
            rows += f"""
            <tr>
                <td>{host.get('ip', 'N/A')}</td>
                <td>{host.get('hostname', 'N/A')}</td>
                <td>{host.get('mac', 'N/A')}</td>
                <td>{host.get('status', 'N/A')}</td>
                <td>{ports_str}</td>
                <td>{services_str}</td>
            </tr>
            """
        
        return f"""
        <table>
            <thead>
                <tr>
                    <th>IP Adresi</th>
                    <th>Hostname</th>
                    <th>MAC Adresi</th>
                    <th>Durum</th>
                    <th>Açık Portlar</th>
                    <th>Servisler</th>
                </tr>
            </thead>
            <tbody>
                {rows}
            </tbody>
        </table>
        """
        
    def _generate_wifi_table_html(self, results: List[Dict]) -> str:
        """WiFi tablosu HTML"""
        if not results:
            return "<p>WiFi taraması yapılmadı.</p>"
        
        rows = ""
        for network in results:
            rows += f"""
            <tr>
                <td>{network.get('ssid', 'N/A')}</td>
                <td>{network.get('bssid', 'N/A')}</td>
                <td>{network.get('signal', 0)}%</td>
                <td>{network.get('channel', 'N/A')}</td>
                <td>{network.get('security', 'N/A')}</td>
                <td>{network.get('encryption', 'N/A')}</td>
                <td><span class="risk-badge risk-{network.get('risk_level', 'düşük').lower()}">{network.get('risk_level', 'N/A')}</span></td>
            </tr>
            """
        
        return f"""
        <table>
            <thead>
                <tr>
                    <th>SSID</th>
                    <th>BSSID</th>
                    <th>Sinyal</th>
                    <th>Kanal</th>
                    <th>Güvenlik</th>
                    <th>Şifreleme</th>
                    <th>Risk</th>
                </tr>
            </thead>
            <tbody>
                {rows}
            </tbody>
        </table>
        """
        
    def _generate_recommendations_html(self, findings: List[Dict]) -> str:
        """Genel öneriler HTML"""
        critical_count = sum(1 for f in findings if f.get("risk_level") == "KRİTİK")
        
        recommendations = "<ul style='line-height: 2;'>"
        
        if critical_count > 0:
            recommendations += "<li><strong>🚨 ACİL:</strong> Kritik seviyedeki zafiyetleri derhal giderin.</li>"
        
        recommendations += """
            <li><strong>🔒 Şifreleme:</strong> Tüm hassas verilerin şifrelendiğinden emin olun.</li>
            <li><strong>🔑 Kimlik Doğrulama:</strong> Güçlü şifreler ve çok faktörlü kimlik doğrulama kullanın.</li>
            <li><strong>🔄 Güncellemeler:</strong> Tüm sistemleri ve yazılımları düzenli olarak güncelleyin.</li>
            <li><strong>🛡️ Güvenlik Duvarı:</strong> Gereksiz portları kapatın ve güvenlik duvarı kurallarını gözden geçirin.</li>
            <li><strong>📊 İzleme:</strong> Düzenli güvenlik taramaları ve log izleme yapın.</li>
            <li><strong>📚 Eğitim:</strong> Personele güvenlik farkındalık eğitimi verin.</li>
            <li><strong>💾 Yedekleme:</strong> Düzenli yedekleme stratejisi uygulayın.</li>
        </ul>
        """
        
        return recommendations
        
    def _generate_text_preview(self, scan_results: List[Dict], 
                               wifi_results: List[Dict],
                               risk_findings: List[Dict]) -> str:
        """Metin önizleme oluştur"""
        stats = self._calculate_statistics(scan_results, wifi_results, risk_findings)
        
        preview = f"""
═══════════════════════════════════════════════════════════════
                    MİRAS GÜVENLİK ANALİZ RAPORU
═══════════════════════════════════════════════════════════════
Tarih: {datetime.now().strftime("%d.%m.%Y %H:%M:%S")}

📊 İSTATİSTİKLER
─────────────────────────────────────────────────────────────
• Kritik Risk: {stats['critical']}
• Yüksek Risk: {stats['high']}
• Orta Risk: {stats['medium']}
• Düşük Risk: {stats['low']}
• Taranan Cihaz: {stats['total_hosts']}
• WiFi Ağı: {stats['total_wifi']}
• Toplam Bulgu: {stats['total_findings']}

🔍 ÖNE ÇIKAN BULGULAR
─────────────────────────────────────────────────────────────
"""
        
        # İlk 5 kritik/yüksek bulgu
        critical_findings = [f for f in risk_findings if f.get("risk_level") in ["KRİTİK", "YÜKSEK"]][:5]
        
        for idx, finding in enumerate(critical_findings, 1):
            preview += f"""
{idx}. [{finding.get('risk_level')}] {finding.get('finding')}
   Etkilenen: {finding.get('affected')}
   Çözüm: {finding.get('solution')[:100]}...
"""
        
        preview += "\n═══════════════════════════════════════════════════════════════\n"
        preview += "Detaylı rapor için HTML/PDF dosyasını görüntüleyin.\n"
        preview += "═══════════════════════════════════════════════════════════════\n"
        
        return preview
        
    def get_preview(self) -> str:
        """Son oluşturulan raporun önizlemesini döndür"""
        return self.last_preview
