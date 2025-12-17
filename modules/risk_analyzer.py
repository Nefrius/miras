"""
MİRAS Risk Analiz Modülü
Port, servis ve zafiyet bazlı risk değerlendirmesi
"""

from typing import List, Dict, Tuple
import json
from pathlib import Path


class RiskAnalyzer:
    """
    Güvenlik risklerini analiz eden sınıf
    """
    
    def __init__(self):
        """Risk analizörünü başlat"""
        self.findings = []
        self.statistics = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0
        }
        
        # Risk veritabanını yükle
        self._load_vulnerability_database()
        
    def _load_vulnerability_database(self):
        """Zafiyet veritabanını yükle"""
        # Kritik portlar ve servislerin risk değerlendirmesi
        self.port_risks = {
            # Kritik riskli portlar
            21: {
                "risk": "KRİTİK",
                "service": "FTP",
                "vulnerability": "Şifresiz veri aktarımı",
                "cve": "CVE-2001-0755",
                "solution": "SFTP veya FTPS kullanın. FTP'yi devre dışı bırakın.",
                "owasp": "A02:2021 – Cryptographic Failures"
            },
            23: {
                "risk": "KRİTİK",
                "service": "Telnet",
                "vulnerability": "Şifrelenmemiş uzak erişim",
                "cve": "CVE-1999-0619",
                "solution": "SSH kullanın. Telnet'i tamamen kapatın.",
                "owasp": "A02:2021 – Cryptographic Failures"
            },
            445: {
                "risk": "KRİTİK",
                "service": "SMB",
                "vulnerability": "EternalBlue, ransomware saldırıları",
                "cve": "CVE-2017-0144",
                "solution": "SMB v1'i devre dışı bırakın. Windows güncellemelerini yapın.",
                "owasp": "A06:2021 – Vulnerable Components"
            },
            3389: {
                "risk": "KRİTİK",
                "service": "RDP",
                "vulnerability": "BlueKeep, brute-force saldırıları",
                "cve": "CVE-2019-0708",
                "solution": "Güçlü şifreler kullanın, NLA aktifleştirin, VPN arkasına alın.",
                "owasp": "A07:2021 – Identification and Authentication Failures"
            },
            
            # Yüksek riskli portlar
            22: {
                "risk": "YÜKSEK",
                "service": "SSH",
                "vulnerability": "Brute-force saldırıları, zayıf kimlik doğrulama",
                "cve": "CVE-2023-38408",
                "solution": "Anahtar tabanlı kimlik doğrulama, fail2ban, port değiştirme.",
                "owasp": "A07:2021 – Identification and Authentication Failures"
            },
            3306: {
                "risk": "YÜKSEK",
                "service": "MySQL",
                "vulnerability": "Varsayılan kimlik bilgileri, SQL injection",
                "cve": "CVE-2022-21595",
                "solution": "Sadece localhost'tan erişim, güçlü şifreler, güvenlik duvarı.",
                "owasp": "A03:2021 – Injection"
            },
            5432: {
                "risk": "YÜKSEK",
                "service": "PostgreSQL",
                "vulnerability": "Yetkisiz erişim, veri sızıntısı",
                "cve": "CVE-2023-39417",
                "solution": "pg_hba.conf yapılandırması, SSL/TLS, güçlü şifreler.",
                "owasp": "A01:2021 – Broken Access Control"
            },
            27017: {
                "risk": "YÜKSEK",
                "service": "MongoDB",
                "vulnerability": "Kimlik doğrulama olmadan erişim",
                "cve": "CVE-2021-20329",
                "solution": "Kimlik doğrulama aktifleştir, bind_ip yapılandır.",
                "owasp": "A01:2021 – Broken Access Control"
            },
            
            # Orta riskli portlar
            80: {
                "risk": "ORTA",
                "service": "HTTP",
                "vulnerability": "Şifrelenmemiş web trafiği",
                "cve": "CWE-319",
                "solution": "HTTPS kullanın, HTTP'den HTTPS'e yönlendirme yapın.",
                "owasp": "A02:2021 – Cryptographic Failures"
            },
            8080: {
                "risk": "ORTA",
                "service": "HTTP-Proxy",
                "vulnerability": "Web uygulama zafiyetleri",
                "cve": "N/A",
                "solution": "Güvenlik başlıkları ekleyin, WAF kullanın.",
                "owasp": "A05:2021 – Security Misconfiguration"
            },
            5900: {
                "risk": "ORTA",
                "service": "VNC",
                "vulnerability": "Zayıf kimlik doğrulama",
                "cve": "CVE-2006-2369",
                "solution": "Güçlü şifreler, SSH tüneli, IP kısıtlaması.",
                "owasp": "A07:2021 – Identification and Authentication Failures"
            },
            
            # Düşük riskli portlar
            443: {
                "risk": "DÜŞÜK",
                "service": "HTTPS",
                "vulnerability": "SSL/TLS yapılandırma hataları",
                "cve": "N/A",
                "solution": "Güncel TLS versiyonu (1.2+), güçlü cipher suites.",
                "owasp": "A02:2021 – Cryptographic Failures"
            },
            53: {
                "risk": "DÜŞÜK",
                "service": "DNS",
                "vulnerability": "DNS amplification saldırıları",
                "cve": "N/A",
                "solution": "Rate limiting, DNSSEC, recursive sorguları kısıtla.",
                "owasp": "A05:2021 – Security Misconfiguration"
            }
        }
        
        # Servis versiyonu tabanlı zafiyetler
        self.service_vulnerabilities = {
            "Apache": {
                "2.4.49": {
                    "risk": "KRİTİK",
                    "cve": "CVE-2021-41773",
                    "description": "Path traversal ve RCE",
                    "solution": "Apache 2.4.51 veya üstüne güncelleyin"
                },
                "2.4.50": {
                    "risk": "KRİTİK",
                    "cve": "CVE-2021-42013",
                    "description": "Path traversal",
                    "solution": "Apache 2.4.51 veya üstüne güncelleyin"
                }
            },
            "OpenSSH": {
                "7.4": {
                    "risk": "YÜKSEK",
                    "cve": "CVE-2018-15473",
                    "description": "Kullanıcı numaralandırma",
                    "solution": "OpenSSH 8.0 veya üstüne güncelleyin"
                }
            },
            "vsftpd": {
                "2.3.4": {
                    "risk": "KRİTİK",
                    "cve": "CVE-2011-2523",
                    "description": "Backdoor",
                    "solution": "vsftpd 3.0.3 veya üstüne güncelleyin"
                }
            }
        }
        
    def analyze(self, network_results: List[Dict], 
                wifi_results: List[Dict]) -> List[Dict]:
        """
        Tüm sonuçları analiz et ve riskleri belirle
        
        Args:
            network_results: Ağ tarama sonuçları
            wifi_results: WiFi tarama sonuçları
            
        Returns:
            Risk bulguları listesi
        """
        self.findings = []
        self._reset_statistics()
        
        # Ağ tarama sonuçlarını analiz et
        for host in network_results:
            self._analyze_host(host)
        
        # WiFi sonuçlarını analiz et
        for network in wifi_results:
            self._analyze_wifi(network)
        
        # Risk seviyesine göre sırala (Kritik -> Düşük)
        risk_order = {"KRİTİK": 0, "YÜKSEK": 1, "ORTA": 2, "DÜŞÜK": 3}
        self.findings.sort(key=lambda x: risk_order.get(x["risk_level"], 4))
        
        return self.findings
        
    def _analyze_host(self, host: Dict):
        """
        Tek bir host'u analiz et
        
        Args:
            host: Host bilgileri
        """
        ip = host.get("ip", "Unknown")
        hostname = host.get("hostname", "N/A")
        ports = host.get("ports", [])
        services = host.get("services", [])
        
        # Her açık port için risk analizi
        for idx, port in enumerate(ports):
            if port in self.port_risks:
                risk_info = self.port_risks[port]
                
                finding = {
                    "finding": f"{risk_info['service']} servisi açık",
                    "risk_level": risk_info["risk"],
                    "affected": f"{ip}:{port} ({hostname})",
                    "reference": f"{risk_info['cve']} | {risk_info['owasp']}",
                    "solution": risk_info["solution"],
                    "description": risk_info["vulnerability"],
                    "port": port,
                    "service": risk_info["service"]
                }
                
                self.findings.append(finding)
                self._update_statistics(risk_info["risk"])
            else:
                # Bilinmeyen port - düşük risk
                service_name = services[idx] if idx < len(services) else "Unknown"
                
                finding = {
                    "finding": f"Açık port tespit edildi",
                    "risk_level": "DÜŞÜK",
                    "affected": f"{ip}:{port} ({hostname})",
                    "reference": "Genel port tarama bulgusu",
                    "solution": "Gereksiz servisleri kapatın, güvenlik duvarı kuralları gözden geçirin.",
                    "description": f"{service_name} servisi",
                    "port": port,
                    "service": service_name
                }
                
                self.findings.append(finding)
                self._update_statistics("DÜŞÜK")
        
        # Servis versiyonlarını kontrol et
        for service in services:
            self._check_service_vulnerabilities(service, ip, hostname)
            
    def _analyze_wifi(self, network: Dict):
        """
        WiFi ağını analiz et
        
        Args:
            network: WiFi ağ bilgileri
        """
        ssid = network.get("ssid", "Unknown")
        security = network.get("security", "Open")
        risk_level = network.get("risk_level", "ORTA")
        
        # Güvenlik protokolüne göre bulgu oluştur
        if security == "Open":
            finding = {
                "finding": "Şifresiz WiFi ağı",
                "risk_level": "KRİTİK",
                "affected": f"SSID: {ssid}",
                "reference": "CWE-319: Cleartext Transmission",
                "solution": "En az WPA2-PSK şifreleme kullanın. Ağı kapatın veya şifreleyin.",
                "description": "Tüm trafik şifresiz iletiliyor",
                "network": ssid
            }
        elif security == "WEP":
            finding = {
                "finding": "Eski WEP şifreleme",
                "risk_level": "KRİTİK",
                "affected": f"SSID: {ssid}",
                "reference": "CVE-2001-0534",
                "solution": "WPA2 veya WPA3 kullanın.",
                "description": "WEP dakikalar içinde kırılabilir",
                "network": ssid
            }
        elif security == "WPA":
            finding = {
                "finding": "Zayıf WPA şifreleme",
                "risk_level": "YÜKSEK",
                "affected": f"SSID: {ssid}",
                "reference": "CVE-2008-1447",
                "solution": "WPA2-PSK veya WPA3'e yükseltin.",
                "description": "WPA protokolü güncel değil",
                "network": ssid
            }
        elif security == "WPA2-PSK":
            finding = {
                "finding": "WPA2-PSK kullanımda",
                "risk_level": "ORTA",
                "affected": f"SSID: {ssid}",
                "reference": "CVE-2017-13077 (KRACK)",
                "solution": "Güçlü şifre (16+ karakter) kullanın. WPA3'e yükseltmeyi düşünün.",
                "description": "KRACK saldırısına karşı savunmasız olabilir",
                "network": ssid
            }
        elif security in ["WPA2-Enterprise", "WPA3"]:
            finding = {
                "finding": "Güvenli WiFi şifreleme",
                "risk_level": "DÜŞÜK",
                "affected": f"SSID: {ssid}",
                "reference": "En İyi Uygulama",
                "solution": "Mevcut konfigürasyonu koruyun. Düzenli güvenlik denetimleri yapın.",
                "description": f"{security} modern ve güvenli bir protokoldür",
                "network": ssid
            }
        else:
            return  # Bilinmeyen güvenlik protokolü
        
        self.findings.append(finding)
        self._update_statistics(finding["risk_level"])
        
    def _check_service_vulnerabilities(self, service_str: str, ip: str, hostname: str):
        """
        Servis versiyonuna göre zafiyet kontrol et
        
        Args:
            service_str: Servis string'i (örn: "Apache 2.4.49")
            ip: IP adresi
            hostname: Hostname
        """
        # Servis adı ve versiyonunu ayır
        parts = service_str.split()
        if len(parts) < 2:
            return
        
        service_name = parts[0]
        version = parts[1] if len(parts) > 1 else None
        
        if service_name in self.service_vulnerabilities and version:
            if version in self.service_vulnerabilities[service_name]:
                vuln_info = self.service_vulnerabilities[service_name][version]
                
                finding = {
                    "finding": f"Zafiyetli {service_name} versiyonu",
                    "risk_level": vuln_info["risk"],
                    "affected": f"{ip} ({hostname}) - {service_str}",
                    "reference": vuln_info["cve"],
                    "solution": vuln_info["solution"],
                    "description": vuln_info["description"],
                    "service": service_name,
                    "version": version
                }
                
                self.findings.append(finding)
                self._update_statistics(vuln_info["risk"])
                
    def _update_statistics(self, risk_level: str):
        """
        İstatistikleri güncelle
        
        Args:
            risk_level: Risk seviyesi
        """
        risk_map = {
            "KRİTİK": "critical",
            "YÜKSEK": "high",
            "ORTA": "medium",
            "DÜŞÜK": "low"
        }
        
        key = risk_map.get(risk_level)
        if key:
            self.statistics[key] += 1
            
    def _reset_statistics(self):
        """İstatistikleri sıfırla"""
        self.statistics = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0
        }
        
    def get_statistics(self) -> Dict[str, int]:
        """
        Risk istatistiklerini döndür
        
        Returns:
            İstatistik dictionary'si
        """
        return self.statistics
        
    def get_all_findings(self) -> List[Dict]:
        """
        Tüm bulguları döndür
        
        Returns:
            Bulgular listesi
        """
        return self.findings
        
    def get_critical_findings(self) -> List[Dict]:
        """
        Sadece kritik bulguları döndür
        
        Returns:
            Kritik bulgular listesi
        """
        return [f for f in self.findings if f["risk_level"] == "KRİTİK"]
        
    def get_risk_score(self) -> Tuple[int, str]:
        """
        Genel risk skorunu hesapla
        
        Returns:
            (skor, seviye) tuple'ı
        """
        # Ağırlıklı skorlama
        score = (
            self.statistics["critical"] * 10 +
            self.statistics["high"] * 5 +
            self.statistics["medium"] * 2 +
            self.statistics["low"] * 1
        )
        
        # Seviye belirleme
        if score >= 50:
            level = "KRİTİK"
        elif score >= 25:
            level = "YÜKSEK"
        elif score >= 10:
            level = "ORTA"
        else:
            level = "DÜŞÜK"
        
        return score, level
        
    def generate_summary(self) -> str:
        """
        Özet rapor oluştur
        
        Returns:
            Özet metin
        """
        score, level = self.get_risk_score()
        
        summary = f"""
╔════════════════════════════════════════════════════════════════╗
║                     MİRAS RİSK ANALİZ RAPORU                   ║
╠════════════════════════════════════════════════════════════════╣
║ Genel Risk Seviyesi: {level:<44} ║
║ Risk Skoru: {score:<52} ║
╠════════════════════════════════════════════════════════════════╣
║ Toplam Bulgu Sayısı: {len(self.findings):<43} ║
║   • Kritik Risk: {self.statistics['critical']:<46} ║
║   • Yüksek Risk: {self.statistics['high']:<46} ║
║   • Orta Risk: {self.statistics['medium']:<48} ║
║   • Düşük Risk: {self.statistics['low']:<47} ║
╚════════════════════════════════════════════════════════════════╝
"""
        
        return summary
