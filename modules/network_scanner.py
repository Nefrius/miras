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


class NetworkScanner:
    """
    Ağ tarama ve cihaz keşfi için ana sınıf
    """
    
    def __init__(self):
        """Tarayıcıyı başlat"""
        self.nm = nmap.PortScanner()
        self.stop_flag = False
        self.results = []
        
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
        Hedef ağı tara
        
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
            
            # Her IP için tarama yap
            for idx, ip in enumerate(ip_list):
                if self.stop_flag:
                    break
                
                # İlerlemeyi güncelle
                if progress_callback:
                    progress_callback((idx + 1) / total_ips)
                
                # Taramayı gerçekleştir
                host_info = self._scan_host(ip, port_range, nmap_args)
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
            "Hızlı Tarama": "-T4 -F",  # Hızlı, yaygın portlar
            "Detaylı Tarama": "-T4 -A -sV",  # Servis versiyonu, OS tespiti
            "Stealth Tarama": "-sS -T2",  # SYN tarama, yavaş
            "Agresif Tarama": "-T5 -A -O -sV --script=vuln"  # Agresif, zafiyet taraması
        }
        return modes.get(scan_mode, "-T4 -F")
        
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
            # Önce ping kontrolü yap (hızlı) - timeout azaltıldı
            if not self._is_host_up(ip):
                return None
            
            # Nmap taraması - timeout ekle
            self.nm.scan(ip, port_range, arguments=nmap_args + " --host-timeout 30s")
            
            if ip not in self.nm.all_hosts():
                return None
            
            host_info = {
                "ip": ip,
                "hostname": self._get_hostname(ip),
                "mac": self._get_mac_address(ip),
                "status": self.nm[ip].state(),
                "ports": [],
                "services": [],
                "os": self._get_os_info(ip),
                "vulnerabilities": []
            }
            
            # Port bilgilerini topla
            if "tcp" in self.nm[ip]:
                for port in self.nm[ip]["tcp"].keys():
                    port_info = self.nm[ip]["tcp"][port]
                    if port_info["state"] == "open":
                        host_info["ports"].append(port)
                        
                        service_name = port_info.get("name", "unknown")
                        service_version = port_info.get("version", "")
                        
                        service_str = f"{service_name}"
                        if service_version:
                            service_str += f" {service_version}"
                        
                        host_info["services"].append(service_str)
            
            return host_info
            
        except Exception as e:
            print(f"Host tarama hatası ({ip}): {str(e)}")
            return None
            
    def _is_host_up(self, ip: str) -> bool:
        """
        Host'un çevrimiçi olup olmadığını kontrol et
        
        Args:
            ip: Kontrol edilecek IP
            
        Returns:
            True ise host çevrimiçi
        """
        try:
            # Hızlı socket testi (timeout azaltıldı)
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.5)  # 1'den 0.5'e düşürüldü
            
            # Yaygın portları test et
            common_test_ports = [80, 443, 22, 445, 3389]
            for port in common_test_ports:
                try:
                    result = sock.connect_ex((ip, port))
                    if result == 0:
                        sock.close()
                        return True
                except:
                    continue
            
            sock.close()
            
            # ARP denemesi (sadece local network için)
            try:
                if ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("172."):
                    arp = ARP(pdst=ip)
                    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
                    packet = ether/arp
                    
                    conf.verb = 0
                    result = srp(packet, timeout=0.5, verbose=0)[0]  # timeout azaltıldı
                    
                    return len(result) > 0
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
        
    def get_results(self) -> List[Dict]:
        """
        Tarama sonuçlarını döndür
        
        Returns:
            Sonuç listesi
        """
        return self.results
