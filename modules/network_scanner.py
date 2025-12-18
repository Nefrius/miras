"""
MİRAS Ağ Tarayıcı Modülü
Nmap ve Scapy kullanarak ağ keşfi
"""

import nmap
from scapy.all import ARP, Ether, srp, conf
import socket
import ipaddress
from typing import List, Dict, Callable, Optional
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
import time
import requests
from datetime import datetime
import json


class NetworkScanner:
    """
    Ağ tarama ve cihaz keşfi için ana sınıf
    """
    
    def __init__(self):
        """Tarayıcıyı başlat"""
        self.nm = nmap.PortScanner()
        self.stop_flag = False
        self.results = []
        self.device_history = {}  # Cihaz geçmişi
        self.mac_vendor_cache = {}  # MAC vendor önbelleği
        
        # Yaygın port ve servisler
        self.common_ports = {
            20: "FTP Data",
            21: "FTP",
            22: "SSH",
            23: "Telnet",
            25: "SMTP",
            53: "DNS",
            80: "HTTP",
            110: "POP3",
            143: "IMAP",
            443: "HTTPS",
            445: "SMB",
            3306: "MySQL",
            3389: "RDP",
            5432: "PostgreSQL",
            5900: "VNC",
            6379: "Redis",
            8080: "HTTP-Proxy",
            8443: "HTTPS-Alt",
            27017: "MongoDB"
        }
        
    def scan(self, target: str, port_range: str = "1-1000", 
             scan_mode: str = "Hızlı Tarama",
             progress_callback: Optional[Callable] = None) -> List[Dict]:
        """
        Hedef ağı tara (Paralel ve hızlandırılmış)
        
        Args:
            target: Hedef IP veya ağ (örn: 192.168.1.0/24)
            port_range: Taranacak port aralığı (örn: 1-1000)
            scan_mode: Tarama modu
            progress_callback: İlerleme callback fonksiyonu
            
        Returns:
            Bulunan cihazların listesi
        """
        self.stop_flag = False
        self.results = []
        
        try:
            # Tarama moduna göre argümanlar
            nmap_args = self._get_scan_arguments(scan_mode)
            
            # IP aralığını belirle
            ip_list = self._parse_target(target)
            total_ips = len(ip_list)
            
            if progress_callback:
                progress_callback(0.0)
            
            # IP aralığını belirle
            ip_list = self._parse_target(target)
            total_ips = len(ip_list)
            
            # Önce hızlı host keşfi yap
            active_hosts = self._quick_host_discovery(target, progress_callback)
            
            if not active_hosts:
                return []
            
            # Sadece aktif hostları detaylı tara (paralel)
            completed = 0
            with ThreadPoolExecutor(max_workers=5) as executor:
                future_to_ip = {
                    executor.submit(self._scan_host, ip, port_range, nmap_args): ip 
                    for ip in active_hosts
                }
                
                for future in as_completed(future_to_ip):
                    if self.stop_flag:
                        executor.shutdown(wait=False)
                        break
                    
                    completed += 1
                    
                    # İlerlemeyi güncelle
                    if progress_callback:
                        progress_callback(0.3 + 0.7 * (completed / len(active_hosts)))
                    
                    host_info = future.result()
                    if host_info:
                        self.results.append(host_info)
            
            return self.results
            
        except Exception as e:
            raise Exception(f"Tarama hatası: {str(e)}")
            
    def _get_scan_arguments(self, scan_mode: str) -> str:
        """
        Tarama moduna göre nmap argümanlarını döndür
        
        Args:
            scan_mode: Tarama modu
            
        Returns:
            Nmap argümanları
        """
        modes = {
            "Hızlı Tarama": "-T5 -F -n",  # Çok hızlı, DNS çözümleme yok
            "Detaylı Tarama": "-T4 -sV -n",  # Servis versiyonu, DNS yok
            "Stealth Tarama": "-sS -T3 -n",  # SYN tarama
            "Agresif Tarama": "-T5 -A -O -sV --script=vuln"  # Agresif, zafiyet taraması
        }
        return modes.get(scan_mode, "-T5 -F -n")
        
    def _parse_target(self, target: str) -> List[str]:
        """
        Hedef IP/ağı parse et
        
        Args:
            target: IP veya ağ adresi
            
        Returns:
            IP listesi
        """
        try:
            # CIDR notasyonunu kontrol et
            if "/" in target:
                network = ipaddress.ip_network(target, strict=False)
                return [str(ip) for ip in network.hosts()]
            else:
                # Tek IP
                return [target]
        except Exception:
            # Geçersiz format
            return [target]
            
    def _scan_host(self, ip: str, port_range: str, nmap_args: str) -> Optional[Dict]:
        """
        Tek bir hostu tara
        
        Args:
            ip: Hedef IP
            port_range: Port aralığı
            nmap_args: Nmap argümanları
            
        Returns:
            Host bilgileri veya None
        """
        try:
            # YENİ PortScanner instance kullan (ping scan sonuçlarıyla karışmasın)
            nm_port_scan = nmap.PortScanner()
            
            # Port taraması yap
            nm_port_scan.scan(ip, port_range, arguments=nmap_args + " --host-timeout 20s --max-retries 1")
            
            if ip not in nm_port_scan.all_hosts():
                # Port scan başarısız ama host aktif, yine de temel bilgileri döndür
                mac_address = self._get_mac_address(ip)
                return {
                    "ip": ip,
                    "hostname": self._get_hostname(ip),
                    "mac": mac_address,
                    "status": "up",
                    "ports": [],
                    "services": [],
                    "os": "N/A",
                    "vulnerabilities": [],
                    "vendor": self._get_vendor(mac_address),
                    "device_type": self._detect_device_type({
                        "ip": ip,
                        "hostname": self._get_hostname(ip),
                        "mac": mac_address,
                        "vendor": self._get_vendor(mac_address),
                        "ports": []
                    }),
                    "first_seen": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "last_seen": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "connection_status": "Yeni Cihaz" if mac_address not in self.device_history else "Mevcut"
                }
            
            if nm_port_scan[ip].state() != 'up':
                return None
            
            mac_address = self._get_mac_address(ip)
            
            host_info = {
                "ip": ip,
                "hostname": self._get_hostname(ip),
                "mac": mac_address,
                "status": self.nm[ip].state(),
                "ports": [],
                "services": [],
                "os": self._get_os_info(ip),
                "vulnerabilities": [],
                "vendor": self._get_vendor(mac_address),
                "device_type": "Unknown",
                "first_seen": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "last_seen": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "connection_status": "Yeni Cihaz" if mac_address not in self.device_history else "Mevcut"
            }
            
            # Cihaz tipini tahmin et
            host_info["device_type"] = self._detect_device_type(host_info)
            
            # Port bilgilerini topla
            if "tcp" in nm_port_scan[ip]:
                for port in nm_port_scan[ip]["tcp"].keys():
                    port_info = nm_port_scan[ip]["tcp"][port]
                    if port_info["state"] == "open":
                        host_info["ports"].append(port)
                        
                        service_name = port_info.get("name", "unknown")
                        service_version = port_info.get("version", "")
                        
                        service_str = f"{service_name}"
                        if service_version:
                            service_str += f" {service_version}"
                        
                        host_info["services"].append(service_str)
            
            # Cihaz geçmişini güncelle
            if mac_address != "N/A":
                self.device_history[mac_address] = {
                    "ip": ip,
                    "hostname": host_info["hostname"],
                    "last_seen": host_info["last_seen"],
                    "vendor": host_info["vendor"],
                    "device_type": host_info["device_type"]
                }
            
            return host_info
            
        except Exception as e:
            print(f"Host tarama hatası ({ip}): {str(e)}")
            return None
            
    def _quick_host_discovery(self, target: str, progress_callback: Optional[Callable] = None) -> List[str]:
        """
        Hızlı paralel host keşfi (Nmap ping scan)
        
        Args:
            target: Hedef IP/ağ (örn: 192.168.1.0/24 veya 192.168.1.1)
            progress_callback: İlerleme callback
            
        Returns:
            Aktif host listesi
        """
        active_hosts = []
        
        try:
            # Nmap ping scan (çok hızlı, sadece host discovery)
            # -sn: Port scan yapma, sadece host keşfi
            # -T5: En hızlı timing
            # --max-retries 1: Tek deneme
            self.nm.scan(hosts=target, arguments="-sn -T5 --max-retries 1")
            
            if progress_callback:
                progress_callback(0.3)
            
            # Aktif hostları al
            for host in self.nm.all_hosts():
                if self.nm[host].state() == 'up':
                    active_hosts.append(host)
            
            return active_hosts
            
        except Exception as e:
            print(f"[ERROR] Host discovery hatası: {str(e)}")
            import traceback
            traceback.print_exc()
            # Hata durumunda boş liste dön
            return []
        
        return active_hosts
    
    def _is_host_up(self, ip: str) -> bool:
        """
        Host'un çevrimiçi olup olmadığını kontrol et (Çok hızlı)
        
        Args:
            ip: Kontrol edilecek IP
            
        Returns:
            True ise host çevrimiçi
        """
        try:
            # ARP denemesi (yerel ağ için en hızlı)
            if ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("172."):
                try:
                    arp = ARP(pdst=ip)
                    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
                    packet = ether/arp
                    
                    conf.verb = 0
                    result = srp(packet, timeout=0.3, verbose=0)[0]  # Çok kısa timeout
                    
                    if len(result) > 0:
                        return True
                except:
                    pass
            
            # Hızlı TCP ping - sadece en yaygın portlar
            for port in [80, 443]:
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(0.2)  # Çok kısa timeout
                    result = sock.connect_ex((ip, port))
                    sock.close()
                    
                    if result == 0:
                        return True
                except:
                    pass
                
            return False
            
        except Exception:
            return False
                
    def _get_hostname(self, ip: str) -> str:
        """
        IP adresinin hostname'ini al
        
        Args:
            ip: IP adresi
            
        Returns:
            Hostname veya "N/A"
        """
        try:
            hostname = socket.gethostbyaddr(ip)[0]
            return hostname
        except:
            # Nmap'ten dene
            try:
                if ip in self.nm.all_hosts():
                    hostnames = self.nm[ip].hostnames()
                    if hostnames:
                        return hostnames[0]["name"]
            except:
                pass
            return "N/A"
            
    def _get_mac_address(self, ip: str) -> str:
        """
        IP adresinin MAC adresini al
        
        Args:
            ip: IP adresi
            
        Returns:
            MAC adresi veya "N/A"
        """
        try:
            # Nmap'ten al
            if ip in self.nm.all_hosts():
                if "mac" in self.nm[ip]["addresses"]:
                    return self.nm[ip]["addresses"]["mac"]
            
            # Scapy ile dene
            arp = ARP(pdst=ip)
            ether = Ether(dst="ff:ff:ff:ff:ff:ff")
            packet = ether/arp
            
            conf.verb = 0
            result = srp(packet, timeout=1, verbose=0)[0]
            
            if result:
                return result[0][1].hwsrc
                
        except Exception:
            pass
            
        return "N/A"
        
    def _get_os_info(self, ip: str) -> str:
        """
        İşletim sistemi bilgisini al
        
        Args:
            ip: IP adresi
            
        Returns:
            OS bilgisi veya "N/A"
        """
        try:
            if ip in self.nm.all_hosts():
                if "osmatch" in self.nm[ip]:
                    os_matches = self.nm[ip]["osmatch"]
                    if os_matches:
                        return os_matches[0]["name"]
        except Exception:
            pass
            
        return "N/A"
        
    def scan_specific_ports(self, ip: str, ports: List[int]) -> Dict[int, Dict]:
        """
        Belirli portları tara
        
        Args:
            ip: Hedef IP
            ports: Taranacak port listesi
            
        Returns:
            Port bilgileri
        """
        results = {}
        
        for port in ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                result = sock.connect_ex((ip, port))
                
                if result == 0:
                    service = self.common_ports.get(port, "Unknown")
                    results[port] = {
                        "state": "open",
                        "service": service
                    }
                    
                sock.close()
                
            except Exception:
                continue
                
        return results
        
    def get_network_interfaces(self) -> List[Dict]:
        """
        Sistem ağ arayüzlerini listele
        
        Returns:
            Ağ arayüzleri listesi
        """
        try:
            from scapy.all import get_if_list, get_if_addr, get_if_hwaddr
            
            interfaces = []
            for iface in get_if_list():
                try:
                    ip = get_if_addr(iface)
                    mac = get_if_hwaddr(iface)
                    
                    interfaces.append({
                        "name": iface,
                        "ip": ip,
                        "mac": mac
                    })
                except:
                    continue
                    
            return interfaces
            
        except Exception as e:
            print(f"Arayüz listeleme hatası: {str(e)}")
            return []
            
    def stop(self):
        """Taramayı durdur"""
        self.stop_flag = True
        
    def _get_vendor(self, mac_address: str) -> str:
        """
        MAC adresinden cihaz üreticisini bul
        
        Args:
            mac_address: MAC adresi
            
        Returns:
            Üretici adı
        """
        if mac_address == "N/A" or not mac_address:
            return "Bilinmiyor"
        
        # Önbellekten kontrol et
        if mac_address in self.mac_vendor_cache:
            return self.mac_vendor_cache[mac_address]
        
        try:
            # MAC adresini temizle (sadece ilk 3 byte - OUI)
            mac_prefix = mac_address.replace(":", "").replace("-", "")[:6].upper()
            
            # Yerel vendor listesi (en yaygın üreticiler)
            local_vendors = {
                "00155D": "Microsoft",
                "001C42": "Parallels",
                "525400": "QEMU/KVM",
                "080027": "VirtualBox",
                "00E04C": "Realtek",
                "D8CB8A": "Micro-Star",
                "70B3D5": "TP-Link",
                "A83FA1": "ASUS",
                "2C4053": "Xiaomi",
                "F0B429": "Huawei",
                "3C7C3F": "Samsung",
                "AC84C6": "Apple",
                "B8E856": "Apple",
                "00F76F": "Apple",
                "38F9D3": "Apple",
                "A45E60": "Apple",
                "E85B5B": "LG Electronics",
                "C8D9D2": "Sony",
                "1866DA": "Google",
                "F4F5D8": "Google",
                "002454": "Intel",
                "7085C2": "Intel",
                "94DBC9": "Azurewave",
                "002522": "Cisco",
                "001B21": "HP",
                "005056": "VMware",
                "000C29": "VMware",
            }
            
            if mac_prefix in local_vendors:
                vendor = local_vendors[mac_prefix]
                self.mac_vendor_cache[mac_address] = vendor
                return vendor
            
            # Online API'den dene (çok hızlı timeout)
            try:
                url = f"https://api.macvendors.com/{mac_address}"
                response = requests.get(url, timeout=0.5)
                if response.status_code == 200:
                    vendor = response.text.strip()
                    self.mac_vendor_cache[mac_address] = vendor
                    return vendor
            except:
                pass
                
        except Exception:
            pass
        
        return "Bilinmiyor"
    
    def _detect_device_type(self, host_info: Dict) -> str:
        """
        Host bilgilerine göre cihaz tipini tahmin et
        
        Args:
            host_info: Host bilgileri
            
        Returns:
            Cihaz tipi
        """
        hostname = host_info.get("hostname", "").lower()
        vendor = host_info.get("vendor", "").lower()
        ports = host_info.get("ports", [])
        os_info = host_info.get("os", "").lower()
        
        # Router/Gateway tespiti
        if any(p in ports for p in [80, 443, 8080]) and any(p in ports for p in [53]):
            return "🌐 Router/Gateway"
        
        # Sunucu tespiti
        if any(p in ports for p in [22, 21, 3389, 5900, 3306, 5432, 27017]):
            return "🖥️ Sunucu"
        
        # Yazıcı tespiti
        if any(p in ports for p in [515, 631, 9100]):
            return "🖨️ Yazıcı"
        
        # IoT/Akıllı Cihaz
        if "xiaomi" in vendor or "tp-link" in vendor or "tuya" in vendor:
            return "💡 IoT/Akıllı Cihaz"
        
        # Telefon/Tablet
        if "samsung" in vendor or "apple" in vendor or "huawei" in vendor or "xiaomi" in vendor:
            if "iphone" in hostname or "ipad" in hostname or "android" in hostname:
                return "📱 Telefon/Tablet"
        
        # Laptop/PC
        if "windows" in os_info or "linux" in os_info or "mac os" in os_info:
            return "💻 Bilgisayar"
        
        if "microsoft" in vendor or "dell" in vendor or "hp" in vendor or "lenovo" in vendor:
            return "💻 Bilgisayar"
        
        # Apple cihazları
        if "apple" in vendor:
            if "macbook" in hostname or "imac" in hostname:
                return "💻 Mac"
            return "📱 Apple Cihazı"
        
        # NAS/Depolama
        if "synology" in vendor or "qnap" in vendor or "western digital" in vendor:
            return "💾 NAS/Depolama"
        
        # TV/Medya oynatıcı
        if "lg" in vendor or "sony" in vendor or "samsung" in vendor:
            if any(p in ports for p in [8008, 8009]):  # Chromecast/Smart TV portları
                return "📺 Smart TV"
        
        # Konsol
        if "sony" in vendor or "microsoft" in vendor or "nintendo" in vendor:
            return "🎮 Oyun Konsolu"
        
        return "❓ Bilinmiyor"
    
    def get_device_changes(self) -> Dict[str, List[Dict]]:
        """
        Yeni bağlanan ve ayrılan cihazları tespit et
        
        Returns:
            Değişiklik listesi
        """
        changes = {
            "new_devices": [],
            "offline_devices": []
        }
        
        current_macs = {h["mac"] for h in self.results if h["mac"] != "N/A"}
        
        # Yeni cihazlar
        for host in self.results:
            mac = host.get("mac")
            if mac != "N/A" and host.get("connection_status") == "Yeni Cihaz":
                changes["new_devices"].append(host)
        
        # Çevrimdışı cihazlar
        for mac, info in self.device_history.items():
            if mac not in current_macs:
                changes["offline_devices"].append(info)
        
        return changes
    
    def get_network_statistics(self) -> Dict:
        """
        Ağ istatistiklerini hesapla
        
        Returns:
            İstatistikler
        """
        stats = {
            "total_devices": len(self.results),
            "device_types": {},
            "vendors": {},
            "os_types": {},
            "open_ports_count": 0,
            "vulnerable_count": 0
        }
        
        for host in self.results:
            # Cihaz tipi
            device_type = host.get("device_type", "Bilinmiyor")
            stats["device_types"][device_type] = stats["device_types"].get(device_type, 0) + 1
            
            # Vendor
            vendor = host.get("vendor", "Bilinmiyor")
            stats["vendors"][vendor] = stats["vendors"].get(vendor, 0) + 1
            
            # OS
            os_info = host.get("os", "N/A")
            if os_info != "N/A":
                stats["os_types"][os_info] = stats["os_types"].get(os_info, 0) + 1
            
            # Açık portlar
            stats["open_ports_count"] += len(host.get("ports", []))
            
            # Zafiyetler
            if host.get("vulnerabilities"):
                stats["vulnerable_count"] += 1
        
        return stats
    
    def get_results(self) -> List[Dict]:
        """
        Tarama sonuçlarını döndür
        
        Returns:
            Sonuç listesi
        """
        return self.results
