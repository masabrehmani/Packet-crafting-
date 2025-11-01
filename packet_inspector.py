#!/usr/bin/env python3
"""
Windows Network Enumeration Toolkit
No Dependencies - Uses Only Built-in Windows Commands
"""

import argparse
import sys
import json
import socket
import subprocess
import os
import platform
from datetime import datetime
from typing import Dict, List, Any

class NetworkScanner:
    """Network port scanning"""
    
    def __init__(self, target: str):
        self.target = target
    
    def scan_ports(self) -> Dict[str, Any]:
        """Scan common Windows service ports"""
        print(f"\n[1/5] Scanning ports on {self.target}...")
        
        ports_to_scan = {
            21: "FTP",
            22: "SSH", 
            23: "Telnet",
            53: "DNS",
            80: "HTTP",
            88: "Kerberos",
            135: "RPC",
            139: "NetBIOS",
            389: "LDAP",
            443: "HTTPS", 
            445: "SMB",
            464: "Kerberos Passwd",
            636: "LDAPS",
            1433: "MSSQL",
            3268: "Global Catalog",
            3389: "RDP",
            5985: "WinRM"
        }
        
        open_ports = {}
        
        for port, service in ports_to_scan.items():
            if self.is_port_open(port):
                open_ports[port] = service
                print(f"   [+] {port}/tcp - {service}")
        
        return {"open_ports": open_ports}
    
    def is_port_open(self, port: int) -> bool:
        """Check if a port is open"""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(2)
                result = sock.connect_ex((self.target, port))
                return result == 0
        except:
            return False

class NetBIOSEnumerator:
    """NetBIOS name service enumeration"""
    
    def __init__(self, target: str):
        self.target = target
    
    def enumerate(self) -> Dict[str, Any]:
        """Enumerate NetBIOS information"""
        print(f"\n[2/5] NetBIOS enumeration for {self.target}...")
        
        results = {}
        
        # Try nbtstat command
        results['nbtstat'] = self.run_nbtstat()
        
        # Get hostname
        results['hostname'] = self.get_hostname()
        
        return results
    
    def run_nbtstat(self) -> List[str]:
        """Run nbtstat -A command"""
        nb_results = []
        try:
            cmd = ["nbtstat", "-A", self.target]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            
            if result.returncode == 0:
                lines = result.stdout.split('\n')
                for line in lines:
                    line = line.strip()
                    if line and any(x in line for x in ['<00>', '<20>', '<1c>', '<1b>']):
                        nb_results.append(line)
                        print(f"   [+] {line}")
            else:
                print(f"   [-] nbtstat failed: {result.stderr.strip()}")
        except Exception as e:
            print(f"   [-] nbtstat error: {e}")
        
        return nb_results
    
    def get_hostname(self) -> str:
        """Get target hostname"""
        try:
            hostname = socket.gethostbyaddr(self.target)
            print(f"   [+] Resolved hostname: {hostname[0]}")
            return hostname[0]
        except:
            print("   [-] Could not resolve hostname")
            return ""

class SMBEnumerator:
    """SMB share and service enumeration"""
    
    def __init__(self, target: str):
        self.target = target
    
    def enumerate(self) -> Dict[str, Any]:
        """Enumerate SMB services"""
        print(f"\n[3/5] SMB enumeration for {self.target}...")
        
        results = {}
        
        # Get SMB shares
        results['shares'] = self.get_smb_shares()
        
        # Check SMB port
        results['smb_port_open'] = self.check_smb_port()
        
        # Check anonymous access
        results['anonymous_access'] = self.check_anonymous_access()
        
        return results
    
    def get_smb_shares(self) -> List[str]:
        """Get SMB shares using net view"""
        shares = []
        try:
            cmd = ["net", "view", f"\\\\{self.target}"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
            
            if result.returncode == 0:
                lines = result.stdout.split('\n')
                for line in lines:
                    line = line.strip()
                    if line and any(x in line for x in ['Disk', 'Print', 'IPC']):
                        shares.append(line)
                        print(f"   [+] Share: {line}")
            else:
                error_msg = result.stderr.strip()
                if "System error 5" in error_msg:
                    print("   [-] Access denied: Need credentials")
                elif "System error 53" in error_msg:
                    print("   [-] Network path not found")
                elif "System error 1219" in error_msg:
                    print("   [-] Multiple connections not allowed")
                else:
                    print(f"   [-] net view failed: {error_msg}")
                    
        except subprocess.TimeoutExpired:
            print("   [-] net view timed out")
        except Exception as e:
            print(f"   [-] net view error: {e}")
        
        return shares
    
    def check_smb_port(self) -> bool:
        """Check if SMB port is open"""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(3)
                result = sock.connect_ex((self.target, 445))
                is_open = result == 0
                if is_open:
                    print("   [+] SMB port 445 is open")
                return is_open
        except:
            print("   [-] SMB port check failed")
            return False
    
    def check_anonymous_access(self) -> bool:
        """Check for anonymous SMB access"""
        try:
            # Try to connect with empty credentials
            cmd = ["net", "use", f"\\\\{self.target}\\IPC$", "/user:''", "''"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            
            if result.returncode == 0:
                print("   [!] ANONYMOUS ACCESS ALLOWED - Security Risk!")
                # Clean up
                subprocess.run(["net", "use", f"\\\\{self.target}\\IPC$", "/delete"], 
                             capture_output=True)
                return True
            else:
                print("   [+] Anonymous access blocked (secure)")
                return False
        except Exception as e:
            print(f"   [-] Anonymous check failed: {e}")
            return False

class ActiveDirectoryEnumerator:
    """Active Directory enumeration"""
    
    def __init__(self, target: str, domain: str = None):
        self.target = target
        self.domain = domain
    
    def enumerate(self) -> Dict[str, Any]:
        """Enumerate AD information"""
        print(f"\n[4/5] Active Directory enumeration...")
        
        results = {}
        
        # Get domain info
        results['domain_info'] = self.get_domain_info()
        
        # Get users
        results['users'] = self.get_domain_users()
        
        # Get groups
        results['groups'] = self.get_domain_groups()
        
        return results
    
    def get_domain_info(self) -> Dict[str, str]:
        """Get domain information"""
        domain_info = {}
        
        # Try systeminfo first
        try:
            cmd = ["systeminfo"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            
            if result.returncode == 0:
                lines = result.stdout.split('\n')
                for line in lines:
                    if "Domain:" in line:
                        domain_info['domain'] = line.split(":")[1].strip()
                        print(f"   [+] Domain: {domain_info['domain']}")
                    elif "Logon Server" in line:
                        domain_info['logon_server'] = line.split(":")[1].strip()
        except Exception as e:
            print(f"   [-] systeminfo failed: {e}")
        
        # Try nltest if domain is available
        if self.domain:
            try:
                cmd = ["nltest", "/dsgetdc:" + self.domain]
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
                
                if result.returncode == 0:
                    lines = result.stdout.split('\n')
                    for line in lines:
                        if "DC Name" in line:
                            domain_info['dc_name'] = line.split(":")[1].strip()
                            print(f"   [+] Domain Controller: {domain_info['dc_name']}")
            except:
                pass
        
        return domain_info
    
    def get_domain_users(self) -> List[str]:
        """Get domain users"""
        users = []
        try:
            cmd = ["net", "user", "/domain"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
            
            if result.returncode == 0:
                lines = result.stdout.split('\n')
                capture = False
                
                for line in lines:
                    line = line.strip()
                    if "User accounts for" in line:
                        capture = True
                        continue
                    elif "command completed successfully" in line.lower():
                        break
                    elif capture and line and "---" not in line:
                        users.append(line)
                
                print(f"   [+] Found {len(users)} domain users")
                # Show first 5 users
                for user in users[:5]:
                    print(f"      - {user}")
                if len(users) > 5:
                    print(f"      ... and {len(users)-5} more")
                    
        except Exception as e:
            print(f"   [-] User enumeration failed: {e}")
        
        return users
    
    def get_domain_groups(self) -> List[str]:
        """Get domain groups"""
        groups = []
        try:
            cmd = ["net", "group", "/domain"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
            
            if result.returncode == 0:
                lines = result.stdout.split('\n')
                capture = False
                
                for line in lines:
                    line = line.strip()
                    if "Group Accounts for" in line:
                        capture = True
                        continue
                    elif "command completed successfully" in line.lower():
                        break
                    elif capture and line and "---" not in line:
                        groups.append(line)
                
                print(f"   [+] Found {len(groups)} domain groups")
                # Show first 5 groups
                for group in groups[:5]:
                    print(f"      - {group}")
                if len(groups) > 5:
                    print(f"      ... and {len(groups)-5} more")
                    
        except Exception as e:
            print(f"   [-] Group enumeration failed: {e}")
        
        return groups

class WindowsInfoCollector:
    """Collect local Windows information"""
    
    def __init__(self):
        pass
    
    def collect(self) -> Dict[str, Any]:
        """Collect system information"""
        print(f"\n[5/5] Collecting local system information...")
        
        results = {}
        
        # Basic system info
        results['system_info'] = self.get_system_info()
        
        # Network info
        results['network_info'] = self.get_network_info()
        
        # User info
        results['user_info'] = self.get_user_info()
        
        return results
    
    def get_system_info(self) -> Dict[str, str]:
        """Get basic system information"""
        info = {
            'computer_name': platform.node(),
            'system': platform.system(),
            'release': platform.release(),
            'version': platform.version(),
            'architecture': platform.architecture()[0],
            'processor': platform.processor()
        }
        
        print(f"   [+] Computer: {info['computer_name']}")
        print(f"   [+] OS: {info['system']} {info['release']}")
        print(f"   [+] Architecture: {info['architecture']}")
        
        return info
    
    def get_network_info(self) -> Dict[str, Any]:
        """Get network configuration"""
        network_info = {}
        try:
            cmd = ["ipconfig", "/all"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            
            if result.returncode == 0:
                lines = result.stdout.split('\n')
                for line in lines:
                    if "IPv4 Address" in line and ":" in line:
                        ip = line.split(":")[1].strip()
                        if ip and not ip.startswith("127.") and not ip.startswith("169.254."):
                            print(f"   [+] IP Address: {ip}")
                    elif "Physical Address" in line:
                        mac = line.split(":")[1].strip()
                        if mac:
                            print(f"   [+] MAC Address: {mac}")
                            
        except Exception as e:
            print(f"   [-] Network info failed: {e}")
        
        return network_info
    
    def get_user_info(self) -> Dict[str, Any]:
        """Get user information"""
        user_info = {}
        try:
            # Get current user
            user_info['current_user'] = os.getlogin()
            print(f"   [+] Current user: {user_info['current_user']}")
            
            # Get local users
            cmd = ["net", "user"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            
            if result.returncode == 0:
                lines = result.stdout.split('\n')
                users = []
                capture = False
                
                for line in lines:
                    line = line.strip()
                    if "User accounts for" in line:
                        capture = True
                        continue
                    elif "command completed successfully" in line.lower():
                        break
                    elif capture and line and "---" not in line:
                        users.append(line)
                
                user_info['local_users'] = users
                print(f"   [+] Local users: {len(users)}")
                
        except Exception as e:
            print(f"   [-] User info failed: {e}")
        
        return user_info

class EnumerationToolkit:
    """Main enumeration toolkit"""
    
    def __init__(self, target: str, domain: str = None):
        self.target = target
        self.domain = domain
        self.results = {}
    
    def run_enumeration(self):
        """Run complete enumeration"""
        banner = r"""
╔════════════════════════════════════════════════════════════════╗
║                WINDOWS NETWORK ENUMERATION TOOL               ║
║                     No Dependencies Required                  ║
║                       For Educational Use                     ║
╚════════════════════════════════════════════════════════════════╝
"""
        print(banner)
        
        print(f"Target: {self.target}")
        if self.domain:
            print(f"Domain: {self.domain}")
        print(f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("=" * 60)
        
        # Run all enumeration modules
        network_scanner = NetworkScanner(self.target)
        self.results['network'] = network_scanner.scan_ports()
        
        netbios_enum = NetBIOSEnumerator(self.target)
        self.results['netbios'] = netbios_enum.enumerate()
        
        smb_enum = SMBEnumerator(self.target)
        self.results['smb'] = smb_enum.enumerate()
        
        ad_enum = ActiveDirectoryEnumerator(self.target, self.domain)
        self.results['active_directory'] = ad_enum.enumerate()
        
        win_collector = WindowsInfoCollector()
        self.results['local_system'] = win_collector.collect()
        
        return self.results
    
    def generate_report(self, filename: str = None):
        """Generate JSON report"""
        if not filename:
            filename = f"network_scan_{self.target}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        
        report = {
            'scan_target': self.target,
            'scan_domain': self.domain,
            'scan_timestamp': datetime.now().isoformat(),
            'results': self.results
        }
        
        try:
            with open(filename, 'w') as f:
                json.dump(report, f, indent=2)
            print(f"\n[+] Report saved: {filename}")
            return filename
        except Exception as e:
            print(f"[-] Failed to save report: {e}")
            return None
    
    def print_summary(self):
        """Print summary of findings"""
        print("\n" + "=" * 60)
        print("SCAN SUMMARY")
        print("=" * 60)
        
        # Network summary
        network = self.results.get('network', {})
        open_ports = network.get('open_ports', {})
        print(f"\n📍 Network Services:")
        print(f"   Open ports: {len(open_ports)}")
        for port, service in open_ports.items():
            print(f"   - {port}/tcp: {service}")
        
        # SMB summary
        smb = self.results.get('smb', {})
        shares = smb.get('shares', [])
        anonymous = smb.get('anonymous_access', False)
        print(f"\n📁 SMB Shares:")
        print(f"   Shares found: {len(shares)}")
        print(f"   Anonymous access: {'⚠️  YES (RISKY)' if anonymous else ' No'}")
        
        # AD summary
        ad = self.results.get('active_directory', {})
        users = ad.get('users', [])
        groups = ad.get('groups', [])
        domain_info = ad.get('domain_info', {})
        print(f"\n Active Directory:")
        print(f"   Domain users: {len(users)}")
        print(f"   Domain groups: {len(groups)}")
        if 'domain' in domain_info:
            print(f"   Domain: {domain_info['domain']}")
        
        # Local system
        local = self.results.get('local_system', {})
        system_info = local.get('system_info', {})
        print(f"\n Local System:")
        print(f"   Computer: {system_info.get('computer_name', 'Unknown')}")
        print(f"   OS: {system_info.get('system', 'Unknown')} {system_info.get('release', '')}")

def main():
    parser = argparse.ArgumentParser(description="Windows Network Enumeration Tool")
    parser.add_argument("target", help="Target IP address or hostname to scan")
    parser.add_argument("-d", "--domain", help="Domain name for AD enumeration")
    parser.add_argument("-o", "--output", help="Output filename for JSON report")
    
    args = parser.parse_args()
    
    # Quick help if no arguments
    if len(sys.argv) == 1:
        print("Windows Network Enumeration Tool")
        print("\nUsage examples:")
        print("  python windows_scanner.py 192.168.1.100")
        print("  python windows_scanner.py dc.company.com -d COMPANY")
        print("  python windows_scanner.py 192.168.1.100 -o my_scan_report.json")
        print("\nFeatures:")
        print("   Port scanning")
        print("   NetBIOS enumeration") 
        print("   SMB share discovery")
        print("   Active Directory info")
        print("   Local system info")
        print("   JSON report generation")
        return
    
    # Run the enumeration
    toolkit = EnumerationToolkit(args.target, args.domain)
    
    try:
        print("[!] This tool should only be used on networks you own or have permission to test!")
        print("[!] Starting enumeration in 3 seconds...")
        import time
        time.sleep(3)
        
        toolkit.run_enumeration()
        toolkit.generate_report(args.output)
        toolkit.print_summary()
        
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user")
    except Exception as e:
        print(f"\n[!] Scan failed: {e}")

if __name__ == "__main__":
    main()
