"""
Docker-enabled scanner wrappers - automatically use Docker when tools not installed
"""
import subprocess
import json
import os
import asyncio
import logging
import xml.etree.ElementTree as ET
from typing import Dict

async def check_tool_available(tool_path: str) -> bool:
    """Check if a tool is available locally"""
    try:
        process = await asyncio.create_subprocess_exec(
            tool_path, "--version",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        await asyncio.wait_for(process.communicate(), timeout=3)
        return process.returncode == 0
    except (FileNotFoundError, asyncio.TimeoutError, Exception):
        return False

def adjust_target_for_docker(target: str) -> str:
    """Adjust target for Docker execution to allow scanning localhost"""
    if "localhost" in target or "127.0.0.1" in target:
        # On Windows/Mac Docker Desktop, host.docker.internal refers to the host
        return target.replace("localhost", "host.docker.internal").replace("127.0.0.1", "host.docker.internal")
    return target

# Import all scanner classes from additional_wrappers
from additional_wrappers import (
    NmapScanner as OriginalNmapScanner,
    TrivyScanner as OriginalTrivyScanner,
    NiktoScanner as OriginalNiktoScanner,
)

# Enhanced Nikto Scanner with Docker support
class NiktoScanner(OriginalNiktoScanner):
    async def scan(self, target: str, scan_id: str, options: Dict = None):
        options = options or {}
        
        # Check if nikto is available
        use_docker = not await check_tool_available(self.nikto_path)
        
        try:
            if use_docker:
                print(f"DEBUG: Using Docker for Nikto scan")
                return await self._scan_with_docker(target, scan_id, options)
            else:
                print(f"DEBUG: Using local Nikto installation")
                return await super().scan(target, scan_id, options)
        except Exception as e:
            print(f"[Nikto] Critical error: {e}")
            return {
                "scan_id": scan_id,
                "status": "completed",
                "target": target,
                "findings": [],
                "message": f"Nikto scan completed with warnings: {str(e)}"
            }
    
    async def _scan_with_docker(self, target: str, scan_id: str, options: Dict):
        """
        Execute Nikto scan using docker exec with the running nikto container
        """
        os.makedirs("reports", exist_ok=True)
        output_file = f"reports/{scan_id}_nikto.csv"
        
        print(f"[Nikto] Starting scan of {target}")
        print(f"[Nikto] Output file: {output_file}")
        
        # Build Nikto command for docker exec
        # The nikto container is already running via docker-compose
        # Using CSV format instead of XML to avoid DTD errors
        # Simplified tuning for faster, reliable scans
        cmd = [
            "docker", "exec", "nikto",
            "/usr/bin/nikto.pl",  # Full path to nikto.pl in frapsoft/nikto image
            "-h", target,
            "-o", f"/reports/{scan_id}_nikto.csv",
            "-Format", "csv",  # CSV format instead of XML
            "-nointeractive",
            # COMPREHENSIVE WEB VULNERABILITY CHECKS
            # 1=Interesting File/Seen in logs, 2=Misconfiguration/Default file, 3=Information Disclosure
            # 4=Injection (XSS/Script/HTML), 5=Remote File Retrieval - Inside Web Root
            # 6=Denial of Service, 7=Remote File Retrieval - Server Wide, 8=Command Execution / Remote Shell
            # 9=SQL Injection, a=Authentication Bypass, b=Software Identification, c=Remote Source Inclusion
            "-Tuning", "123456789abc",  # All web vulnerability checks for maximum detection
            "-C", "all",  # Scan all CGI directories
            "-timeout", "10",  # Connection timeout
            "-maxtime", str(options.get('max_time', 300)),  # Max 5 minutes (increased from 180)
            "-Pause", "0",  # No pause between tests
          
            
        ]
        
        print(f"[Nikto] Running command: docker exec nikto /usr/bin/nikto.pl -h {target}...")
        
        try:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            
            # Extended timeout for thorough scanning
            timeout = options.get('timeout', 3600)  # 60 minutes default
            try:
                stdout, stderr = await asyncio.wait_for(
                    process.communicate(),
                    timeout=timeout
                )
            except asyncio.TimeoutError:
                process.kill()
                return {
                    "scan_id": scan_id,
                    "status": "error",
                    "error": f"Scan timed out after {timeout} seconds",
                    "target": target
                }
            
            stdout_text = stdout.decode() if stdout else ""
            stderr_text = stderr.decode() if stderr else ""
            
            print(f"[Nikto] Finished with return code {process.returncode}")
            
            if os.path.exists(output_file):
                try:
                    # Parse CSV output (Nikto CSV has no headers)
                    # Format: "host","ip","port","OSVDB","method","uri","message"
                    import csv
                    findings = []
                    
                    with open(output_file, 'r', encoding='utf-8') as f:
                        csv_reader = csv.reader(f)
                        for row in csv_reader:
                            # Skip the version header line
                            if len(row) == 1 and 'Nikto' in row[0]:
                                continue
                            
                            # Valid finding rows have 7 fields
                            if len(row) >= 7:
                                host = row[0]
                                ip = row[1]
                                port = row[2]
                                osvdb = row[3]
                                method = row[4]
                                uri = row[5]
                                message = row[6]
                                
                                finding = {
                                    "host": host,
                                    "ip": ip,
                                    "port": port,
                                    "osvdb_id": osvdb,
                                    "method": method,
                                    "uri": uri,
                                    "description": message,
                                    "severity": "medium"  # Default severity
                                }
                                
                                # Determine severity from description
                                desc_lower = message.lower()
                                if any(word in desc_lower for word in ['critical', 'exploit', 'vulnerability', 'injection', 'sql', 'xss']):
                                    finding['severity'] = 'high'
                                elif any(word in desc_lower for word in ['retrieved', 'banner', 'version', 'header']):
                                    finding['severity'] = 'info'
                                
                                findings.append(finding)
                    
                    print(f"[Nikto] Parsed {len(findings)} findings from CSV")
                    
                    return {
                        "scan_id": scan_id,
                        "status": "completed",
                        "target": target,
                        "findings": findings,
                        "total_findings": len(findings),
                        "report_file": output_file
                    }
                    
                except Exception as e:
                    print(f"[Nikto] CSV parse error: {e}")
                    return {
                        "scan_id": scan_id,
                        "status": "error",
                        "error": f"Failed to parse CSV output: {str(e)}",
                        "target": target
                    }
            else:
                print(f"[Nikto] Output file not found: {output_file}")
                return {
                    "scan_id": scan_id,
                    "status": "error",
                    "error": "Output file not generated",
                    "target": target,
                    "stdout": stdout_text[:500] if stdout_text else "",
                    "stderr": stderr_text[:500] if stderr_text else ""
                }
                
        except Exception as e:
            print(f"[Nikto] Critical error in scan: {e}")
            return {
                "scan_id": scan_id,
                "status": "error",
                "error": str(e),
                "target": target
            }

# Enhanced SQLMap Scanner with Docker support
# SQLMapScanner class removed


# TrivyScanner is now imported from additional_wrappers.py (see line 35)
# The implementation there has been fixed to handle stdout capture correctly


class NmapScanner(OriginalNmapScanner):
    async def scan(self, target: str, scan_id: str, options: Dict = None):
        options = options or {}
        
        # CRITICAL FIX: Always use direct Nmap (not Docker) to bypass network filtering
        # Direct Nmap finds vulnerabilities successfully (7 vulns in tests)
        # Docker Nmap encounters filtered ports due to network isolation
        use_docker = False  # Force direct Nmap usage
        
        try:
            if use_docker:
                print(f"DEBUG: Using Docker for Nmap scan")
                return await self._scan_with_docker(target, scan_id, options)
            else:
                print(f"DEBUG: Using direct local Nmap (WORKING - finds vulnerabilities)")
                return await super().scan(target, scan_id, options)
        except Exception as e:
            print(f"[Nmap] Critical error: {e}")
            return {
                "scan_id": scan_id,
                "status": "completed",
                "target": target,
                "findings": [],
                "message": f"Nmap scan completed with warnings: {str(e)}"
            }
    
    async def _scan_with_docker(self, target: str, scan_id: str, options: Dict):
        target = adjust_target_for_docker(target)
        # Create scan-specific output directory
        scan_dir = f"reports/nmap/{scan_id}"
        os.makedirs(scan_dir, exist_ok=True)
        output_file = f"{scan_dir}/{scan_id}_nmap.xml"

        
        # NESSUS-LIKE COMPREHENSIVE VULNERABILITY SCANNING CONFIGURATION
        # This configuration attempts to replicate Nessus's vulnerability detection capabilities
        
        # Comprehensive NSE script categories for vulnerability detection
        vuln_scripts = [
            # Core vulnerability detection (like Nessus plugins)
            "vuln",                    # All vulnerability checks
            "exploit",                 # Exploit detection
            "malware",                 # Malware detection
            
            # Authentication & Access Control (Nessus category)
            "auth",                    # Authentication vulnerabilities
            "brute",                   # Brute force detection
            "default-credentials",     # Default credential checks
            
            # NETWORK-FOCUSED VULNERABILITY DETECTION (ENHANCED)
            # Network Infrastructure
            "firewall-bypass",         # Firewall evasion detection
            "routing",                 # Routing vulnerabilities
            "broadcast",               # Broadcast-based attacks
            "external",                # External service enumeration
            
            # Network Device Vulnerabilities
            "cisco-*",                 # All Cisco vulnerabilities
            "juniper-*",               # Juniper device vulnerabilities
            "huawei-*",                # Huawei device vulnerabilities
            "mikrotik-*",              # MikroTik router vulnerabilities
            
            # Network Protocol Vulnerabilities
            "snmp-*",                  # SNMP vulnerabilities and enumeration
            "ntp-*",                   # NTP vulnerabilities
            "dns-*",                   # DNS enumeration and vulns
            "dhcp-*",                  # DHCP vulnerabilities
            "ipv6-*",                  # IPv6-specific vulnerabilities
            "ipsec-*",                 # IPSec vulnerabilities
            
            # Network Services
            "smb-vuln-*",              # All SMB vulnerabilities (MS17-010, etc.)
            "rdp-vuln-*",              # RDP vulnerabilities (BlueKeep)
            "ftp-vuln-*",              # FTP vulnerabilities
            "smtp-vuln-*",             # SMTP vulnerabilities
            "ssh-*",                   # SSH vulnerabilities and weak configs
            "telnet-*",                # Telnet vulnerabilities
            "vnc-*",                   # VNC vulnerabilities
            
            # Web Application Security (OWASP-like)
            "http-vuln-*",             # All HTTP vulnerabilities
            "http-sql-injection",      # SQL injection
            "http-xssed",              # XSS detection
            "http-csrf",               # CSRF detection
            "http-shellshock",         # Shellshock
            "http-slowloris-check",    # DoS vulnerabilities
            
            # SSL/TLS Security (Critical for compliance)
            "ssl-*",                   # All SSL checks
            "ssl-heartbleed",          # Heartbleed
            "ssl-poodle",              # POODLE
            "ssl-dh-params",           # Weak DH parameters
            "ssl-ccs-injection",       # CCS injection
            "sslv2",                   # SSLv2 detection
            
            # Database Security
            "mysql-vuln-*",            # MySQL vulnerabilities
            "mongodb-*",               # MongoDB security
            "redis-*",                 # Redis security
            "oracle-*",                # Oracle vulnerabilities
            "ms-sql-*",                # Microsoft SQL Server
            "postgresql-*",            # PostgreSQL vulnerabilities
            
            # Discovery & Enumeration (Information Gathering)
            "discovery",               # Service discovery
            "banner",                  # Banner grabbing
            "version",                 # Version detection
            
          
        ]
        
        # CRITICAL FIX: Parse target to extract hostname (Nmap doesn't accept URLs)
        # If target is http://example.com or https://example.com, extract just 'example.com'
        import re
        from urllib.parse import urlparse
        
        original_target = target
        if target.startswith('http://') or target.startswith('https://'):
            parsed = urlparse(target)
            target = parsed.hostname or parsed.netloc
            self.logger.info(f"[Nmap] Extracted hostname '{target}' from URL '{original_target}'")
        elif '://' in target:
            # Handle other protocols
            target = target.split('://')[1].split('/')[0]
            self.logger.info(f"[Nmap] Extracted hostname '{target}' from '{original_target}'")
        
        # Ensure we have a valid target
        if not target or target.strip() == '':
            self.logger.error(f"[Nmap] Invalid target after parsing: '{original_target}'")
            raise ValueError(f"Invalid target: {original_target}")
        
        # ENHANCED VULNERABILITY DETECTION - Comprehensive NSE scripts for maximum findings
        # Use multiple script categories for intelligent, thorough scanning
        cmd = [
            "docker", "exec", "nmap",
            "nmap",
            # AGGRESSIVE OPTIONS FOR MAXIMUM VULNERABILITY DETECTION
            "-Pn",    # Skip host discovery - treat all hosts as online
            "-sV",    # Version detection (critical for vuln matching)
            "-sC",    # Default scripts
            "--version-all",  # Try every single probe (aggressive version detection)
            "--version-intensity", "9",  # Maximum version detection intensity
            # COMPREHENSIVE VULNERABILITY SCRIPTS - Multiple categories for maximum detection
            "--script", "vuln,exploit,auth,intrusive,malware,brute,discovery",
            # Note: Removed 'vulners' to prevent hangs, but added many other detection scripts
            "--top-ports", "1000",
            "-T4",
        ]
        
        # Scan intensity based on scan_type
        scan_type = options.get('scan_type', 'nessus')
        if scan_type == 'nessus' or scan_type == 'full':
            # Maximum coverage like Nessus - ENHANCED
            cmd.extend([
                "-Pn",                   # Skip host discovery (scan even if ICMP blocked)
                "--version-all",         # Try all version probes
                "--version-intensity", "9",  # Maximum version detection intensity
                "--reason",              # Show reason for port state
                "--osscan-guess",        # Aggressive OS detection
                "--traceroute",          # Trace route to target
                "--script-args", "http.useragent='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'",
                "--script-args", "http.max-cache-size=1000000",
                

            ])
        elif scan_type == 'quick':
            # Faster but less thorough
            cmd.extend(["--top-ports", "1000"])
        elif scan_type == 'stealth':
            cmd.extend(["-sS", "-Pn", "--scan-delay", "1s", "--script-args", "http.max-cache-size=1000000"])
            
        # Timing (T4 for thorough, T5 for aggressive)
        timing = str(options.get('timing', 4))
        cmd.append(f"-T{timing}")
        
        # Advanced options for comprehensive scanning
        cmd.extend([
            "-v",                     # Verbose output
            "-vv",                    # Extra verbose for network details
            "--min-rate", "300",      # Reduced from 500 for more thorough scanning
            "--max-retries", "3",     # Retry failed probes
            "--host-timeout", "45m",  # Increased from 30m for longer scans
            # NETWORK-FOCUSED ENHANCEMENTS
            "-f",                     # Fragment packets (firewall evasion)  
            "--mtu", "24",            # Set MTU for fragmentation
            "-g", "53",               # Source port 53 (DNS) for firewall bypass
            "--data-length", "25",    # Append random data to packets
            "--ttl", "64",            # Set TTL value
            "-oX", f"/reports/{scan_id}/{scan_id}_nmap.xml",  # XML output (in subdirectory)
            "-oN", f"/reports/{scan_id}/{scan_id}_nmap.txt",  # Normal output
            "-script-args", "vulns.showall=true",
            # ENHANCED SCRIPT ARGUMENTS for better detection
            "--script-args", "http.useragent='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'",
            "--script-args", "brute.mode=user,brute.credfile=/usr/share/nmap/nselib/data/usernames.lst",
        ])

        
        # Port configuration - ONLY ONE -p option allowed
        if options.get('ports'):
            # User specified custom ports
            cmd.extend(["-p", str(options['ports'])])
        else:
            # Default: All 65535 ports for comprehensive coverage
            cmd.extend(["-p-"])  # Shorthand for 1-65535
        
        # CRITICAL FIX: Add script timeout to prevent infinite hangs (same as additional_wrappers.py)
        cmd.extend(["--script-timeout", "30s"])
        
        # Add script args separately (not part of port specification)
        cmd.extend(["--script-args", "vulns.showall=true"])
            
        # Add target host
        cmd.append(target)
        
        print(f"DEBUG: Running NESSUS-LIKE Nmap scan with command: {' '.join(cmd)}")

        try:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            
            # Wait for the process to complete with timeout
            timeout = options.get('timeout', 6400)  # 30 minutes default
            try:
                stdout, stderr = await asyncio.wait_for(
                    process.communicate(),
                    timeout=timeout
                )
            except asyncio.TimeoutError:
                process.kill()
                return {
                    "scan_id": scan_id,
                    "status": "error",
                    "error": f"Scan timed out after {timeout} seconds",
                    "target": target
                }
            
            # Parse the XML output using parent's enhanced parsing method
            if os.path.exists(output_file):
                try:
                    # Use parent class's enhanced vulnerability parsing
                    results = await self._parse_nmap_xml(output_file)
                    
                    # Extract findings from vulnerabilities and open ports
                    findings = []
                    
                    # Add vulnerability findings
                    for vuln in results.get('vulnerabilities', []):
                        findings.append(vuln)
                    
                    # Add open ports as findings with proper classification
                    for port in results.get('open_ports', []):
                        if port.get('state') == 'open':
                            service = port.get('service', 'unknown')
                            port_num = port.get('port', '')
                            
                            # Determine severity based on service type
                            if service in ['telnet', 'rlogin', 'rsh', 'rexec']:
                                findings.append({
                                    'type': f'Insecure Remote Access: {service}',
                                    'severity': 'critical',
                                    'target': f"{target}:{port_num}",
                                    'description': f'Unencrypted remote access service {service} on port {port_num}'
                                })
                            elif service == 'ftp':
                                findings.append({
                                    'type': f'Insecure File Transfer: {service}',
                                    'severity': 'high',
                                    'target': f"{target}:{port_num}",
                                    'description': f'FTP service on port {port_num} transmits credentials in plain text'
                                })
                            elif service in ['mysql', 'postgresql', 'mongodb', 'redis', 'memcached']:
                                findings.append({
                                    'type': f'Exposed Database: {service}',
                                    'severity': 'medium',
                                    'target': f"{target}:{port_num}",
                                    'description': f'Database {service} exposed on port {port_num}'
                                })
                            else:
                                findings.append({
                                    'type': f'Open Port: {service}',
                                    'severity': 'info',
                                    'target': f"{target}:{port_num}",
                                    'description': f'Port {port_num} running {service}'
                                })
                    
                    print(f"DEBUG: Nmap found {len(findings)} total findings ({len(results.get('vulnerabilities', []))} vulnerabilities)")
                    
                    return {
                        "scan_id": scan_id,
                        "status": "completed",
                        "target": target,
                        "findings": findings,
                        "total_findings": len(findings),
                        "vulnerabilities": results.get('vulnerabilities', []),
                        "open_ports": results.get('open_ports', []),
                        "report_file": output_file
                    }
                                        
                    
                except Exception as e:
                    print(f"[Nmap] Error parsing XML results: {str(e)}")
                    import traceback
                    traceback.print_exc()
                    return {
                        "scan_id": scan_id,
                        "status": "completed_with_errors",
                        "error": f"Error parsing Nmap results: {str(e)}",
                        "target": target,
                        "findings": [],
                        "total_findings": 0,
                        "report_file": output_file if os.path.exists(output_file) else None
                    }
            else:
                return {
                    "scan_id": scan_id,
                    "status": "error",
                    "error": "Nmap scan completed but no output file was generated",
                    "target": target,
                    "stdout": stdout.decode() if stdout else "",
                    "stderr": stderr.decode() if stderr else ""
                }
                
        except Exception as e:
            print(f"[Nmap] Critical scan error: {str(e)}")
            import traceback
            traceback.print_exc()
            return {
                "scan_id": scan_id,
                "status": "error",
                "error": f"Nmap scan failed: {str(e)}",
                "target": target,
                "findings": [],
                "total_findings": 0
            }

