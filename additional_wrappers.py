# sqlmap_wrapper.py
import subprocess
import json
import os
import asyncio
import time
import logging
import re
from typing import Dict, List, Any, Optional, Tuple

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger('SQLMapScanner')

# SQLMapScanner class removed


# ==================== nmap_wrapper.py ====================
from shared_state import scans_db

class NmapScanner:
    def __init__(self, nmap_path: str = "nmap"):
        self.nmap_path = nmap_path
        self.use_docker = False
        self.docker_image = "instrumentisto/nmap"
        
        # Ensure logs directory exists
        os.makedirs("logs", exist_ok=True)
        
        # Configure logging specific to Nmap
        self.logger = logging.getLogger('NmapScanner')
        self.logger.setLevel(logging.INFO)
        if not self.logger.handlers:
            file_handler = logging.FileHandler("logs/nmap_wrapper.log")
            formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
            file_handler.setFormatter(formatter)
            self.logger.addHandler(file_handler)
            stream_handler = logging.StreamHandler()
            stream_handler.setFormatter(formatter)
            self.logger.addHandler(stream_handler)

    async def _check_nmap_installed(self) -> bool:
        """Check if Nmap is installed locally"""
        try:
            process = await asyncio.create_subprocess_exec(
                self.nmap_path, "--version",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            await process.wait()
            return process.returncode == 0
        except (FileNotFoundError, Exception):
            return False

    def _parse_target(self, target: str) -> str:
        """Extract hostname from URL"""
        if not target:
            raise ValueError("Target cannot be empty")
            
        if "://" in target:
            target = target.split("://")[1]
        
        # Remove path and port if present
        target = target.split('/')[0].split(':')[0]
        
        # Validate target format (basic validation)
        # Allow underscores for internal hostnames
        if not re.match(r'^[a-zA-Z0-9.-_]+$', target):
            raise ValueError(f"Invalid target format: {target}")
            
        return target

    async def _run_nmap_docker(self, cmd: list, output_dir: str, timeout: int) -> tuple[str, str, int]:
        """Run Nmap in a Docker container"""
        # Create output directory if it doesn't exist
        os.makedirs(output_dir, exist_ok=True)
        
        # Prepare Docker command
        docker_cmd = [
            "docker", "run", "--rm",
            "--network", "host",  # Use host network for better scanning
            "--privileged", # IMPROVEMENT: Often needed for OS detection/traceroute
            "-v", f"{os.path.abspath(output_dir)}:/reports",
            self.docker_image,
            *cmd[1:]  # Skip the nmap path
        ]
        
        self.logger.info(f"Running Nmap in Docker: {' '.join(docker_cmd)}")
        
        process = await asyncio.create_subprocess_exec(
            *docker_cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        
        try:
            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )
            return stdout.decode('utf-8', errors='replace'), stderr.decode('utf-8', errors='replace'), process.returncode
        except asyncio.TimeoutError:
            process.kill()
            return "", "Nmap scan timed out", 1

    def _normalize_target(self, target: str) -> str:
        """
        Normalize target URL for Docker container access
        Converts localhost/127.0.0.1 to host.docker.internal
        """
        original_target = target
        
        # Handle localhost and 127.0.0.1
        if 'localhost' in target.lower():
            target = target.replace('localhost', 'host.docker.internal')
            target = target.replace('Localhost', 'host.docker.internal')
            target = target.replace('LOCALHOST', 'host.docker.internal')
        elif '127.0.0.1' in target:
            target = target.replace('127.0.0.1', 'host.docker.internal')
        
        if target != original_target:
            self.logger.info(f"Converted target for Docker: {original_target} -> {target}")
            
        return target

    async def scan(self, target: str, scan_id: str, options: Dict = None) -> Dict:
        """
        Run Nmap scan with advanced options
        
      
                
        Returns:
            Dict containing scan results
        """
        options = options or {}
        start_time = time.time()
        scan_type = options.get('scan_type', 'quick')
        
        # OPTIMIZATION: Detect web targets for faster scanning
        is_web_target = target.startswith('http://') or target.startswith('https://')
        
        # IMPROVEMENT: Scan-type-specific default timeouts (REALISTIC values to prevent premature termination)
        if 'scan_timeout' not in options:
            if is_web_target:
                # Web targets scan faster but vuln scripts still need time
                timeout_defaults = {
                    'quick': 180,      # 3 minutes (was 60s - too short)
                    'standard': 600,   # 10 minutes (was 300s)
                    'full': 1200,      # 20 minutes (was 900s)
                    'super': 1800,     # 30 minutes for super web scan
                    'vuln': 900        # 15 minutes (was 600s - often timed out)
                }
            else:
                # Network targets need more time
                timeout_defaults = {
                    'quick': 600,      # 10 minutes (was 300s)
                    'standard': 1200,  # 20 minutes (was 900s)
                    'full': 2400,      # 40 minutes (was 1800s)
                    'super': 3600,     # 1 hour for super network scan
                    'vuln': 1800       # 30 minutes (was 1200s)
                }
            options['scan_timeout'] = timeout_defaults.get(scan_type, 180 if is_web_target else 600)
        
        scan_timeout = options['scan_timeout']
        self.logger.info(f"[Nmap] Scan timeout set to {scan_timeout}s for scan_type '{scan_type}' (web_target={is_web_target})")
        
        # CRITICAL FIX: Parse target to extract hostname (Nmap doesn't accept URLs)
        # If target is http://example.com or https://example.com, extract just 'example.com'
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
        # Check if we should use Docker
        if not await self._check_nmap_installed():
            self.use_docker = True
        
        # Prepare output directory
        output_dir = os.path.abspath(f"reports/nmap/{scan_id}")
        os.makedirs(output_dir, exist_ok=True)
        
        try:
            # Parse and validate target (handles URLs)
            self.logger.info(f"[Nmap] Parsing target: {target}")
            hostname = self._parse_target(target)
            self.logger.info(f"[Nmap] Extracted hostname: {hostname}")
            
            # CRITICAL FIX: Normalize localhost for Docker on Windows
            if self.use_docker:
                hostname = self._normalize_target(hostname)
                self.logger.info(f"[Nmap] Normalized for Docker: {hostname}")
            
            # Build Nmap command
            cmd = [self.nmap_path]
            
            # AGGRESSIVE OPTIONS FOR MAXIMUM VULNERABILITY DETECTION
            cmd.extend([
                "-Pn",  # Skip host discovery - treat all hosts as online
                "-sV",  # Version detection
                "-sC",  # Default scripts
                "-O",   # OS detection
                "--version-all",  # Try every single probe
                "--version-intensity", "9",  # Maximum version detection intensity (was 5)
                "-oX", f"/reports/{scan_id}_nmap.xml",
                "-oN", f"/reports/{scan_id}_nmap.txt",
                "-v"    # Verbose output
            ])
            
            # Timing template (T0-T5, higher is faster)
            timing = str(options.get('timing', 4))  # Default to T4 (faster)
            cmd.extend([f"-T{timing}"])
            
            # OPTIMIZATION: Detect if target is a web URL
            is_web_target = target.startswith('http://') or target.startswith('https://')
            
            # Port specification - OPTIMIZED for web targets
            if options.get('ports'):
                cmd.extend(["-p", str(options['ports'])])
            elif is_web_target:
                # WEB OPTIMIZATION: Only scan common web ports for HTTP targets
                cmd.extend(["-p", "80,443,8000,8080,8443,8888"])
                self.logger.info(f"[Nmap] Web target detected - scanning common web ports only")
            else:
                # Default to top 1000 ports for quick scans, all ports for full scans
                scan_type = options.get('scan_type', 'quick')
                if scan_type == 'full':
                    cmd.append("-p-")  # All ports
                else:
                    cmd.extend(["--top-ports", "100"])  # Reduced from 1000 to 100 for speed
            
            # Scripts based on scan type - ENHANCED FOR MAXIMUM VULNERABILITY DETECTION
            scan_type = options.get('scan_type', 'vuln')  # Default to vuln scan
            
            if is_web_target:
                # WEB OPTIMIZATION: Comprehensive web vulnerability scripts
                cmd.extend(["--script", "http-vuln-*,http-enum,http-headers,http-methods,http-title,ssl-*,auth"])
                self.logger.info(f"[Nmap] Using comprehensive web scripts for HTTP target")
            elif scan_type == 'vuln' or not scan_type:
                # COMPREHENSIVE VULNERABILITY DETECTION - Multiple categories for maximum findings
                cmd.extend(["--script", "vuln,exploit,auth,intrusive,malware,brute,discovery"])
                self.logger.info(f"[Nmap] Using comprehensive vulnerability detection scripts")
            elif scan_type == 'web':
                cmd.extend(["--script", "http-*,ssl-*,auth"])
            elif scan_type == 'full':
                # Full scan: Maximum detection with all categories
                cmd.extend(["-A", "--script", "vuln,exploit,auth,intrusive,malware,brute,discovery"]) 
                self.logger.info(f"[Nmap] SUPER NMAP MODE: Maximum vulnerability detection")
            elif scan_type == 'super': # Explicit super mode
                cmd.extend(["-A", "--script", "vuln,exploit,auth,intrusive,malware,brute,discovery", "--min-rate", "1000"])
                self.logger.info(f"[Nmap] SUPER NMAP MODE: Aggressive comprehensive scan")
            else:
                # Quick scans - still use default + vuln for findings
                cmd.extend(["--script", "default,vuln"])
            
            # CRITICAL FIX: Add script timeout to prevent infinite hangs
            cmd.extend(["--script-timeout", "30s"])
            self.logger.info(f"[Nmap] Script timeout set to 30s to prevent hangs")
            
            # Add custom scripts if provided (in addition to default scripts)
            if options.get('scripts'):
                cmd.extend(["--script", options['scripts']])
            
            # Add target
            cmd.append("--stats-every")
            cmd.append("3s")
            cmd.append(hostname)
            
            self.logger.info(f"[Nmap] ===== SCAN START =====")
            self.logger.info(f"[Nmap] Target: {target} -> {hostname}")
            self.logger.info(f"[Nmap] Scan Type: {scan_type}")
            self.logger.info(f"[Nmap] Timeout: {scan_timeout}s")
            self.logger.info(f"[Nmap] Options: {options}")
            self.logger.info(f"[Nmap] Output directory: {output_dir}")
            self.logger.info(f"[Nmap] Command: {' '.join(cmd)}")
            
            # Run the scan
            if self.use_docker:
                stdout, stderr, returncode = await self._run_nmap_docker(
                    cmd, output_dir, options.get('scan_timeout', 1800)
                )
                # ... Docker progress parsing logic relies on simple execution for now ...
            else:
                # Fix output paths for local execution
                cmd[cmd.index("-oX") + 1] = f"{output_dir}/{scan_id}_nmap.xml"
                cmd[cmd.index("-oN") + 1] = f"{output_dir}/{scan_id}_nmap.txt"
                
                self.logger.info(f"Running local Nmap: {' '.join(cmd)}")
                
                process = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )
                
                # Async output reading and progress tracking
                try:
                    stdout, stderr, returncode = await self._read_output_async(process, scan_timeout, scan_id)
                    
                    if returncode != 0:
                        self.logger.error(f"[Nmap] Scan failed with return code {returncode}. Stderr: {stderr}")
                        raise Exception(f"Nmap failed with code {returncode}: {stderr}")
                    
                    # Mark as 100%
                    if scan_id in scans_db:
                         scans_db[scan_id]["progress"] = "100%"
                         scans_db[scan_id]["status_message"] = "Scan completed"

                    self.logger.info(f"[Nmap] Scan completed with return code: {returncode}")
                
                except asyncio.TimeoutError:
                    # Final timeout handler
                    self.logger.error(f"[Nmap] TIMEOUT: Scan exceeded {scan_timeout}s limit")
                    process.kill()
                    await asyncio.sleep(1)
                    
                    # Try to get partial results
                    self.logger.info(f"[Nmap] Attempting to parse partial results...")
                    raise TimeoutError(f"Nmap scan timed out after {scan_timeout} seconds. Check {output_dir} for partial results.")
            
            # Parse results
            xml_file = f"{output_dir}/{scan_id}_nmap.xml"
            if not os.path.exists(xml_file):
                 self.logger.error(f"[Nmap] Expected XML output file not found: {xml_file}")
                 # Try to list directory contents to see if file has different name
                 try:
                     dir_files = os.listdir(output_dir)
                     self.logger.info(f"[Nmap] Files in output directory: {dir_files}")
                 except Exception as e:
                     self.logger.error(f"[Nmap] Could not list output directory: {e}")
            else:
                self.logger.info(f"[Nmap] Parsing results from: {xml_file}")
            
            results = await self._parse_nmap_xml(xml_file)
            
            # Generate report
            report = {
                "scan_id": scan_id,
                "target": target,
                "status": "completed",
                "start_time": start_time,
                "end_time": time.time(),
                "execution_time": time.time() - start_time,
                "open_ports": results.get("open_ports", []),
                "vulnerabilities": results.get("vulnerabilities", []),
                "os_info": results.get("os_info", {}),
                "host_info": results.get("host_info", {}),
                "scan_stats": results.get("scan_stats", {}),
                "options_used": options,
                "output_dir": output_dir
            }
            
            # Save the full report
            report_path = os.path.join(output_dir, f"{scan_id}_report.json")
            with open(report_path, 'w') as f:
                json.dump(report, f, indent=2)
            
            self.logger.info(f"[Nmap] ===== SCAN COMPLETE =====")
            self.logger.info(f"[Nmap] Open Ports: {len(results.get('open_ports', []))}")
            self.logger.info(f"[Nmap] Vulnerabilities: {len(results.get('vulnerabilities', []))}")
            self.logger.info(f"[Nmap] Execution Time: {time.time() - start_time:.2f}s")
            
            # Add findings list for unified API
            report['findings'] = results.get('vulnerabilities', [])
            report['total_findings'] = len(results.get('vulnerabilities', []))
                
            return report
            
        except TimeoutError as e:
            # IMPROVEMENT: Better timeout error handling with partial results
            self.logger.error(f"[Nmap] Timeout error: {e}")
            
            # Try to parse partial results
            xml_file = f"{output_dir}/{scan_id}_nmap.xml"
            partial_results = {"open_ports": [], "vulnerabilities": []}
            
            if os.path.exists(xml_file):
                self.logger.info(f"[Nmap] Parsing partial results from timeout...")
                try:
                    partial_results = await self._parse_nmap_xml(xml_file)
                    self.logger.info(f"[Nmap] Recovered {len(partial_results.get('open_ports', []))} ports, "
                                   f"{len(partial_results.get('vulnerabilities', []))} vulnerabilities")
                except Exception as parse_err:
                    self.logger.warning(f"[Nmap] Could not parse partial results: {parse_err}")
            
            return {
                "scan_id": scan_id,
                "status": "timeout",
                "error": str(e),
                "target": target,
                "execution_time": time.time() - start_time,
                "open_ports": partial_results.get('open_ports', []),
                "vulnerabilities": partial_results.get('vulnerabilities', []),
                "findings": partial_results.get('vulnerabilities', []),
                "total_findings": len(partial_results.get('vulnerabilities', [])),
                "partial_results": True,
                "message": f"Scan timed out after {scan_timeout}s. Partial results may be available."
            }
            
        except Exception as e:
            self.logger.error(f"[Nmap] Scan failed: {e}", exc_info=True)
            return {
                "scan_id": scan_id,
                "status": "error",
                "error": str(e),
                "target": target,
                "execution_time": time.time() - start_time if 'start_time' in locals() else 0,
                "findings": [],
                "total_findings": 0
            }
    
    async def _read_output_async(self, process, scan_timeout: int, scan_id: str) -> tuple[str, str, int]:
        """Read output from subprocess asynchronously and track progress"""
        stdout_data = []
        stderr_data = []
        
        try:
            start_time_subprocess = time.time()
            # Create a debug file to log raw output
            with open(f"logs/nmap_{scan_id}_debug.log", "wb") as debug_f:
                while True:
                    if time.time() - start_time_subprocess > scan_timeout:
                        process.kill()
                        raise TimeoutError(f"Nmap scan timed out after {scan_timeout} seconds")
                    
                    got_data = False
                    
                    # Read Stdout
                    try:
                        chunk = await asyncio.wait_for(process.stdout.read(1024), timeout=0.1)
                        if chunk:
                            debug_f.write(b"[STDOUT] " + chunk + b"\n")
                            debug_f.flush()
                            text_chunk = chunk.decode('utf-8', errors='replace')
                            stdout_data.append(text_chunk)
                            got_data = True
                    except asyncio.TimeoutError:
                        pass
                        
                    # Read Stderr
                    try:
                        chunk = await asyncio.wait_for(process.stderr.read(1024), timeout=0.1)
                        if chunk:
                            debug_f.write(b"[STDERR] " + chunk + b"\n")
                            debug_f.flush()
                            text_chunk = chunk.decode('utf-8', errors='replace')
                            stderr_data.append(text_chunk)
                            got_data = True
                            
                            # Parse Progress
                            if "About" in text_chunk and "% done" in text_chunk:
                                try:
                                    parts = text_chunk.split("About")
                                    for p in parts[1:]:
                                        if "% done" in p:
                                            percent_str = p.split("% done")[0].strip()
                                            progress = float(percent_str)
                                            if scan_id in scans_db:
                                                scans_db[scan_id]["progress"] = f"{progress:.1f}%"
                                                scans_db[scan_id]["status_message"] = f"Scanning... {progress:.1f}% done"
                                except:
                                    pass
                    except asyncio.TimeoutError:
                        pass
                    
                    if not got_data:
                        if process.returncode is not None:
                            break
                        await asyncio.sleep(0.1)
                        if process.stdout.at_eof() and process.stderr.at_eof():
                            break
            
            # Get remainder
            remaining_stdout, remaining_stderr = await process.communicate()
            if remaining_stdout:
                 stdout_data.append(remaining_stdout.decode('utf-8', errors='replace'))
            if remaining_stderr:
                 stderr_data.append(remaining_stderr.decode('utf-8', errors='replace'))
                 
            return "".join(stdout_data), "".join(stderr_data), process.returncode
            
        except Exception as e:
            self.logger.error(f"[Nmap] Error in reading loop: {e}")
            # Try to return what we have
            return "".join(stdout_data), "".join(stderr_data), process.returncode if process.returncode is not None else 1

    async def _parse_nmap_xml(self, xml_file: str) -> Dict:
        """Parse Nmap XML output and extract relevant information"""
        results = {
            "open_ports": [],
            "vulnerabilities": [],
            "os_info": {},
            "host_info": {},
            "scan_stats": {}
        }
        
        if not os.path.exists(xml_file):
            self.logger.warning(f"Nmap XML file not found: {xml_file}")
            return results
        
        try:
            import xml.etree.ElementTree as ET
            
            try:
                tree = ET.parse(xml_file)
                root = tree.getroot()
            except ET.ParseError as parse_err:
                # XML is incomplete/corrupted - scan was interrupted
                self.logger.error(f"[Nmap] XML parse error: {parse_err}")
                self.logger.error(f"[Nmap] Scan was likely interrupted - XML file incomplete")
                try:
                    file_size = os.path.getsize(xml_file)
                    self.logger.error(f"[Nmap] XML file size: {file_size} bytes (likely truncated)")
                except:
                    pass
                return results  # Return empty results
            
            # Parse host information
            host = root.find('host')
            if host is not None:
                # Host status
                status = host.find('status')
                if status is not None:
                    results['host_info']['status'] = status.get('state', 'unknown')
                
                # IP and MAC addresses
                for addr in host.findall('address'):
                    addr_type = addr.get('addrtype', '').lower()
                    if addr_type == 'ipv4':
                        results['host_info']['ipv4'] = addr.get('addr')
                    elif addr_type == 'ipv6':
                        results['host_info']['ipv6'] = addr.get('addr')
                    elif addr_type == 'mac':
                        results['host_info']['mac'] = addr.get('addr')
                        results['host_info']['vendor'] = addr.get('vendor', 'unknown')
                
                # Hostnames
                hostnames = []
                for hostname in host.findall('hostnames/hostname'):
                    hostnames.append({
                        'name': hostname.get('name', ''),
                        'type': hostname.get('type', '')
                    })
                if hostnames:
                    results['host_info']['hostnames'] = hostnames
                
                # OS detection
                os_info = {}
                os_match = host.find('os/osmatch')
                if os_match is not None:
                    os_info['name'] = os_match.get('name', 'unknown')
                    os_info['accuracy'] = os_match.get('accuracy', '0')
                    
                    # OS details
                    os_info['details'] = []
                    for osclass in os_match.findall('osclass'):
                        os_info['details'].append({
                            'type': osclass.get('type', ''),
                            'vendor': osclass.get('vendor', ''),
                            'osfamily': osclass.get('osfamily', ''),
                            'osgen': osclass.get('osgen', ''),
                            'accuracy': osclass.get('accuracy', '0')
                        })
                
                # Ports and services
                open_ports = []
                for port in host.findall('ports/port'):
                    port_id = port.get('portid')
                    protocol = port.get('protocol')
                    state = port.find('state')
                    service = port.find('service')
                    
                    port_info = {
                        'port': port_id,
                        'protocol': protocol,
                        'state': state.get('state', '') if state is not None else 'unknown',
                        'service': service.get('name', 'unknown') if service is not None else 'unknown',
                        'scripts': []
                    }
                    
                    # Service details
                    if service is not None:
                        port_info.update({
                            'product': service.get('product', ''),
                            'version': service.get('version', ''),
                            'extrainfo': service.get('extrainfo', ''),
                            'cpe': service.get('cpe', '')
                        })
                    
                    # Script output
                    for script in port.findall('script'):
                        script_id = script.get('id', '')
                        script_output = script.get('output', '')
                        
                        # Enhanced vulnerability detection patterns
                        # Check for known vulnerability script categories
                        vuln_script_patterns = [
                            'vuln', 'exploit', 'vulners', 'cve',
                            'sql-injection', 'xss', 'csrf', 'injection',
                            'brute', 'auth', 'enum', 'disclosure',
                            'heartbleed', 'poodle', 'shellshock', 'backdoor',
                            'dos', 'ddos', 'overflow', 'traversal'
                        ]
                        
                        # Determine if this is a security-relevant script
                        is_security_script = any(x in script_id.lower() for x in vuln_script_patterns)
                        
                        # Also check output for vulnerability indicators
                        output_lower = script_output.lower()
                        has_vuln_output = any(x in output_lower for x in [
                            'vulnerable', 'sqli', 'possible', 'injection',
                            'csrf', 'xss', 'found', 'detected', 'admin',
                            'exposed', 'weak', 'insecure', 'misconfigured',
                            'default', 'credentials', 'password'
                        ])
                        
                        # ENHANCED SEVERITY SCORING - Comprehensive keyword analysis
                        severity = 'info'
                        if is_security_script or has_vuln_output:
                            # CRITICAL severity keywords
                            critical_keywords = [
                                'remote code execution', 'rce', 'arbitrary code',
                                'backdoor', 'rootkit', 'malware',
                                'authentication bypass', 'auth bypass', 'unauthenticated',
                                'default credentials', 'hardcoded password', 'no password',
                                'shell access', 'command injection', 'os command',
                                'unrestricted file upload', 'arbitrary file',
                                'path traversal', 'directory traversal'
                            ]
                            
                            # HIGH severity keywords
                            high_keywords = [
                                'sql injection', 'sqli', 'sql-injection',
                                'xss', 'cross-site scripting',
                                'csrf', 'xxe', 'xml external entity',
                                'buffer overflow', 'heap overflow', 'stack overflow',
                                'privilege escalation', 'privesc',
                                'exploit', 'vulnerable', 'cve-',
                                'exposed admin', 'admin panel',
                                'weak cipher', 'weak encryption',
                                'heartbleed', 'shellshock', 'poodle'
                            ]
                            
                            # MEDIUM severity keywords
                            medium_keywords = [
                                'information disclosure', 'info disclosure',
                                'directory listing', 'backup file',
                                'configuration file', 'debug mode',
                                'version disclosure', 'banner',
                                'open redirect', 'clickjacking',
                                'missing security header', 'cors',
                                'weak', 'exposed', 'found', 'possible'
                            ]
                            
                            # Check CRITICAL
                            if any(kw in output_lower for kw in critical_keywords):
                                severity = 'critical'
                            # Check HIGH
                            elif any(kw in output_lower for kw in high_keywords):
                                severity = 'high'
                            # Check MEDIUM
                            elif any(kw in output_lower for kw in medium_keywords):
                                severity = 'medium'
                            else:
                                severity = 'low'
                        
                        # Add script to port info
                        port_info['scripts'].append({
                            'id': script_id,
                            'output': script_output,
                            'severity': severity
                        })
                        
                        # Add to vulnerabilities if it's a security finding
                        if severity in ['critical', 'high', 'medium', 'low'] and (is_security_script or has_vuln_output):
                            results['vulnerabilities'].append({
                                'type': f'Nmap NSE: {script_id}',
                                'port': port_id,
                                'service': port_info['service'],
                                'script_id': script_id,
                                'severity': severity,
                                'description': script_output[:500] if len(script_output) > 500 else script_output,
                                'details': script_output
                            })


                    
                    # Add port to results
                    open_ports.append(port_info)
                
                results['open_ports'] = open_ports
                results['os_info'] = os_info
                
                # Host scripts (not tied to a specific port)
                for script in host.findall('hostscript/script'):
                    script_id = script.get('id', '')
                    script_output = script.get('output', '')
                    
                    output_lower = script_output.lower()
                    
                    # Add to vulnerabilities if it's a security finding
                    if any(x in output_lower for x in ['vulnerable', 'vulnerability', 'exploit', 'exposed', 'weak']):
                        # Determine severity
                        if any(x in output_lower for x in ['critical', 'high', 'remote code', 'rce']):
                            severity = 'critical'
                        elif any(x in output_lower for x in ['high', 'exploit', 'vulnerable']):
                            severity = 'high'
                        else:
                            severity = 'medium'
                        
                        results['vulnerabilities'].append({
                            'type': f'Nmap Host Script: {script_id}',
                            'script_id': script_id,
                            'severity': severity,
                            'description': script_output[:500] if len(script_output) > 500 else script_output,
                            'details': script_output
                        })
            
            # Parse scan statistics
            run_stats = root.find('runstats/finished')
            if run_stats is not None:
                results['scan_stats'] = {
                    'start_time': run_stats.get('start', ''),
                    'end_time': run_stats.get('time', ''),
                    'elapsed': run_stats.get('elapsed', ''),
                    'summary': run_stats.get('summary', ''),
                    'exit': run_stats.get('exit', '')
                }
            
            return results
            
        except Exception as e:
            self.logger.error(f"Error parsing Nmap XML: {e}", exc_info=True)
            return results


# ==================== dalfox_wrapper.py ====================
        except Exception as e:
            self.logger.error(f"Dalfox scan failed: {e}", exc_info=True)
            return {
                "scan_id": scan_id,
                "status": "error",
                "error": str(e),
                "target": target,
                "execution_time": time.time() - start_time if 'start_time' in locals() else 0
            }




# ==================== trivy_wrapper.py ====================
class TrivyScanner:
    def __init__(self, trivy_path: str = "trivy"):
        # Check standard chocolatey path if default is used
        if trivy_path == "trivy":
            choco_path = r"C:\ProgramData\chocolatey\bin\trivy.exe"
            if os.path.exists(choco_path):
                trivy_path = choco_path
                
        self.trivy_path = trivy_path
        self.use_docker = False
        self.docker_image = "aquasec/trivy"
        self.logger = logging.getLogger('TrivyScanner')
        self.cache_dir = os.path.expanduser("~/.cache/trivy")
        
        # Ensure cache directory exists
        os.makedirs(self.cache_dir, exist_ok=True)

    async def _check_trivy_installed(self) -> bool:
        """Check if Trivy is installed locally"""
        try:
            process = await asyncio.create_subprocess_exec(
                self.trivy_path, "--version",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            await process.wait()
            return process.returncode == 0
        except (FileNotFoundError, Exception):
            return False

    async def _run_trivy_docker(self, cmd: list, output_dir: str, timeout: int) -> tuple[str, str, int]:
        """Run Trivy in a Docker container"""
        # Create output directory if it doesn't exist
        os.makedirs(output_dir, exist_ok=True)
        
        # Convert Windows paths to Docker-compatible format
        import platform
        is_windows = platform.system() == "Windows"
        
        # Prepare volume mounts
        volumes = [
            (os.path.abspath(output_dir), "/reports"),
            (self.cache_dir, "/root/.cache/trivy")
        ]
        
        # On Windows, Docker Desktop handles socket automatically - don't mount it
        # On Linux, we need to mount the Docker socket
        if not is_windows:
            volumes.append(("/var/run/docker.sock", "/var/run/docker.sock"))
        
        # Build Docker command
        docker_cmd = ["docker", "run", "--rm"]
        
        # Add volume mounts with proper path formatting
        for host_path, container_path in volumes:
            if is_windows:
                # Convert Windows path to Docker format (C:\path -> /c/path)
                host_path = host_path.replace("\\", "/")
                if ":" in host_path:
                    drive = host_path[0].lower()
                    path = host_path[2:]
                    host_path = f"/{drive}{path}"
            docker_cmd.extend(["-v", f"{host_path}:{container_path}"])
        
        # Add Trivy image
        docker_cmd.append(self.docker_image)
        
        
        # Fix the command to use Docker container paths
        # Convert any local paths in --output to /reports/ paths
        fixed_cmd = []
        skip_next = False
        for i, arg in enumerate(cmd[1:]):  # Skip the trivy path
            if skip_next:
                # This is the output path - convert to container path
                # Extract just the filename from the full path
                output_filename = os.path.basename(arg)
                fixed_cmd.append(f"/reports/{output_filename}")
                self.logger.info(f"Converted output path: {arg} -> /reports/{output_filename}")
                skip_next = False
            elif arg == "--output":
                # Next argument will be the output path
                fixed_cmd.append(arg)
                skip_next = True
            else:
                fixed_cmd.append(arg)
        
        docker_cmd.extend(fixed_cmd)
        
        self.logger.info(f"Running Trivy in Docker: {' '.join(docker_cmd)}")
        
        process = await asyncio.create_subprocess_exec(
            *docker_cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        
        try:
            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )
            return stdout.decode(), stderr.decode(), process.returncode
        except asyncio.TimeoutError:
            process.kill()
            return "", "Trivy scan timed out", 1

    async def _update_trivy_db(self, timeout: int = 600) -> bool:
        """Update Trivy vulnerability database"""
        cmd = [self.trivy_path, "image", "--download-db-only"]
        
        try:
            if self.use_docker:
                # Use a temporary directory for the database update
                with tempfile.TemporaryDirectory() as temp_dir:
                    stdout, stderr, returncode = await self._run_trivy_docker(
                        cmd, temp_dir, timeout
                    )
            else:
                process = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )
                try:
                    stdout, stderr = await asyncio.wait_for(
                        process.communicate(),
                        timeout=timeout
                    )
                    returncode = process.returncode
                except asyncio.TimeoutError:
                    process.kill()
                    self.logger.warning("Trivy database update timed out")
                    return False
            
            if returncode != 0:
                self.logger.error(f"Failed to update Trivy database: {stderr}")
                return False
                
            self.logger.info("Successfully updated Trivy database")
            return True
            
        except Exception as e:
            self.logger.error(f"Error updating Trivy database: {e}")
            return False

    def _normalize_target(self, target: str) -> str:
        """Normalize target for Docker access (localhost -> host.docker.internal)"""
        if 'localhost' in target.lower():
            return target.replace('localhost', 'host.docker.internal')
        elif '127.0.0.1' in target:
            return target.replace('127.0.0.1', 'host.docker.internal')
        return target

    async def scan(self, target: str, scan_id: str, options: Dict = None) -> Dict:
        """
        Run Trivy vulnerability scanner with DYNAMIC target detection
        
     
        """
        options = options or {}
        start_time = time.time()
        
        # VALIDATE TARGET: Trivy doesn't support URL scanning
        if target.startswith('http://') or target.startswith('https://'):
            self.logger.warning(f"Trivy cannot scan URLs: {target}")
            return {
                "scan_id": scan_id,
                "status": "error",
                "target": target,
                "findings": [],
                "total_findings": 0,
                "error": "Trivy does not support URL scanning",
                "message": (
                    "Trivy is designed for scanning container images, filesystems, and repositories - not live web applications. "
                    "For URL/web application scanning, please use: ZAP, Nuclei, or Nikto scanners instead."
                )
            }
        
        # DYNAMIC TARGET DETECTION
        try:
            from target_detector import target_detector, TargetType
            target_type, target_metadata = target_detector.detect_target_type(target)
            self.logger.info(f"Detected target type: {target_type} for {target}")
            
            # Auto-select scan mode if not provided
            if 'scan_type' not in options:
                scan_mode = target_detector.get_trivy_scan_mode(target_type, target)
                options['scan_type'] = scan_mode
                self.logger.info(f"Auto-selected Trivy scan mode: {scan_mode}")
            
            # Prepare target for Trivy
            prepared_target, auto_options = target_detector.prepare_target_for_scanner(
                'trivy', target, target_type, target_metadata
            )
            # Merge auto-detected options
            for key, value in auto_options.items():
                if key not in options:
                    options[key] = value
            
            # Use prepared target
            if prepared_target != target:
                self.logger.info(f"Prepared target: {prepared_target} (from {target})")
                target = prepared_target
                
        except ImportError:
            self.logger.warning("Target detector not available, using default behavior")
        except Exception as e:
            self.logger.warning(f"Target detection failed: {e}, using default behavior")
        
        # Check if we should use Docker
        if not await self._check_trivy_installed():
            self.use_docker = True
            
        # CRITICAL FIX: Normalize localhost for Docker
        if self.use_docker and (target.startswith('http') or 'localhost' in target or '127.0.0.1' in target):
         
             target = self._normalize_target(target)
        
        # Prepare output directory
        output_dir = f"reports/trivy/{scan_id}"
        os.makedirs(output_dir, exist_ok=True)
        
        # Determine scan type
        scan_type = options.get('scan_type', 'image')
        
        # For image scans, pull the image first to ensure it exists for --image-src docker
        if scan_type == 'image':
            self.logger.info(f"Pulling image {target} to ensure it exists locally...")
            try:
                # Try to pull the image
                pull_process = await asyncio.create_subprocess_exec(
                    "docker", "pull", target,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )
                pull_stdout, pull_stderr = await asyncio.wait_for(
                    pull_process.communicate(),
                    timeout=600  # 10 minutes for pull
                )
                if pull_process.returncode != 0:
                    self.logger.warning(f"Failed to pull image {target}: {pull_stderr.decode()}")
                    # If pull fails, we might still try scanning, maybe it's already there or we can try without --image-src docker?
                    # But we force --image-src docker later.
                else:
                    self.logger.info(f"Successfully pulled image {target}")
            except Exception as e:
                self.logger.warning(f"Error pulling image: {e}")

        
        # Prepare output files - use relative paths for Windows compatibility
        json_output = f"{output_dir}/{scan_id}_trivy.json"
        html_output = f"{output_dir}/{scan_id}_trivy.html"
        
        try:
            # Update vulnerability database if needed
            if options.get('update_db', True):
                self.logger.info("Updating Trivy vulnerability database...")
                if not await self._update_trivy_db():
                    self.logger.warning("Failed to update Trivy database, continuing with existing data")
            
        
            cmd = [
                self.trivy_path,
                scan_type,
                "--format", "json",
                "--scanners", "vuln,misconfig,secret,license"
            ]
            
            # For image scans, FORCE Docker daemon connection
            if scan_type == 'image':
                cmd.extend(["--image-src", "docker"])
                self.logger.info(f"Using Docker daemon for image scan: {target}")
            
            # Add target
            cmd.append(target)
            
            # Log the full command for debugging
            self.logger.info(f"Trivy command: {' '.join(cmd)}")
            
            # Severity filtering
            if options.get('severity'):
                if isinstance(options['severity'], (list, tuple)):
                    severity = ",".join(options['severity'])
                else:
                    severity = str(options['severity'])
                cmd.extend(["--severity", severity])
            else:
                # Default to ALL severities to ensure we find vulnerabilities
                cmd.extend(["--severity", "CRITICAL,HIGH,MEDIUM,LOW,UNKNOWN"])
            
            # Vulnerability type
            if options.get('vuln_type'):
                cmd.extend(["--vuln-type", options['vuln_type']])
            
            # Ignore unfixed vulnerabilities
            if options.get('ignore_unfixed', False):
                cmd.append("--ignore-unfixed")
            
            # Timeout - increased to allow full scan completion
            timeout = options.get('timeout', 7200)  # Default 120 minutes (was 60)
            
            # Run the scan
            self.logger.info(f"Starting Trivy {scan_type} scan for {target}")
            
            if self.use_docker:
                stdout, stderr, returncode = await self._run_trivy_docker(
                    cmd, output_dir, timeout
                )
                
                # Fix paths in the output for Docker if any appear in stdout/stderr (less likely without --output)
                stdout = stdout.replace('/reports/', f'{output_dir}/')
                stderr = stderr.replace('/reports/', f'{output_dir}/')
                json_output = f"{output_dir}/{scan_id}_trivy.json"
                html_output = f"{output_dir}/{scan_id}_trivy.html"
            else:
                # Local execution
                json_output = f"{output_dir}/{scan_id}_trivy.json"
                
                process = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )
                
                try:
                    stdout, stderr = await asyncio.wait_for(
                        process.communicate(),
                        timeout=timeout
                    )
                    stdout = stdout.decode() if stdout else ""
                    stderr = stderr.decode() if stderr else ""
                    returncode = process.returncode
                except asyncio.TimeoutError:
                    process.kill()
                    raise TimeoutError(f"Trivy scan timed out after {timeout} seconds")
            
            # Check for command execution errors
            if returncode != 0:
                error_msg = f"Trivy command failed with return code {returncode}"
                if stderr:
                    error_msg += f": {stderr[:500]}"
                self.logger.error(error_msg)
                return {
                    "scan_id": scan_id,
                    "status": "error",
                    "error": error_msg,
                    "target": target,
                    "execution_time": time.time() - start_time
                }
            
            # MANUALLY SAVE STDOUT TO FILE
            if stdout:
                try:
                    with open(json_output, 'w', encoding='utf-8') as f:
                        f.write(stdout)
                    self.logger.info(f"Successfully saved Trivy output to {json_output}")
                except Exception as e:
                    self.logger.error(f"Failed to write Trivy output to file: {e}")
            else:
                self.logger.warning("Trivy finished successfully but produced no stdout output")
            
            # Check if output file was created
            if not os.path.exists(json_output):
                error_msg = f"Trivy output file not created: {json_output}"
                if stderr:
                    error_msg += f" - stderr: {stderr[:500]}"
                self.logger.error(error_msg)
                return {
                    "scan_id": scan_id,
                    "status": "error",
                    "error": error_msg,
                    "target": target,
                    "execution_time": time.time() - start_time
                }
            
            # Parse results
            findings = []
            if os.path.exists(json_output):
                try:
                    with open(json_output, 'r') as f:
                        trivy_data = json.load(f)
                    
                    # Handle both dict (with Results key) and list formats
                    results = []
                    if isinstance(trivy_data, dict):
                        if 'Results' in trivy_data:
                            results = trivy_data['Results']
                    elif isinstance(trivy_data, list):
                        results = trivy_data
                        
                    # Extract all vulnerabilities from all results
                    for result in results:
                        if isinstance(result, dict) and 'Vulnerabilities' in result:
                            vulns = result['Vulnerabilities']
                            if vulns:  # Only process if there are vulnerabilities
                                for vuln in vulns:
                                    # Standardize the vulnerability format
                                    findings.append({
                                        'cve_id': vuln.get('VulnerabilityID', 'Unknown'),
                                        'vulnerability_id': vuln.get('VulnerabilityID', 'Unknown'),
                                        'package': vuln.get('PkgName', 'Unknown'),
                                        'installed_version': vuln.get('InstalledVersion', 'Unknown'),
                                        'fixed_version': vuln.get('FixedVersion', 'Not Fixed'),
                                        'severity': vuln.get('Severity', 'UNKNOWN'),
                                        'title': vuln.get('Title', ''),
                                        'description': vuln.get('Description', ''),
                                        'references': vuln.get('References', []),
                                        'target': result.get('Target', target)
                                    })
                    
                    self.logger.info(f"Extracted {len(findings)} vulnerabilities from Trivy results")
                        
                except Exception as e:
                    self.logger.error(f"Error parsing Trivy JSON output: {e}")
            
            # Calculate statistics
            stats = self._calculate_statistics(findings)
            
            # Generate report
            report = {
                "scan_id": scan_id,
                "target": target,
                "scan_type": scan_type,
                "status": "completed",
                "start_time": start_time,
                "end_time": time.time(),
                "execution_time": time.time() - start_time,
                "findings": findings,
                "statistics": stats,
                "options_used": {
                    k: v for k, v in options.items() 
                    if k not in ['api_key', 'password', 'token']  # Don't include sensitive data
                },
                "output_dir": output_dir,
                "html_report": html_output if os.path.exists(html_output) else None
            }
            
            # Save the full report
            report_path = os.path.join(output_dir, f"{scan_id}_report.json")
            with open(report_path, 'w') as f:
                json.dump(report, f, indent=2)
                
            return report
            
        except Exception as e:
            self.logger.error(f"Trivy scan failed: {e}", exc_info=True)
            return {
                "scan_id": scan_id,
                "status": "error",
                "error": str(e),
                "target": target,
                "execution_time": time.time() - start_time if 'start_time' in locals() else 0
            }
    
    def _calculate_statistics(self, findings: List[Dict]) -> Dict:
        """Calculate statistics from Trivy findings (flat list of vulnerabilities)"""
        stats = {
            'total_vulnerabilities': 0,
            'severity_counts': {},
            'vulnerability_types': {},
            'targets_scanned': 1,  # We don't track targets in flat list easily, assume 1 or derived
            'packages_scanned': 0   # Cannot easily count packages from flat list without duplicates
        }
        
        # Count unique packages if possible
        unique_packages = set()
        
        for vuln in findings:
            if not isinstance(vuln, dict):
                continue
                
            stats['total_vulnerabilities'] += 1
            
            # Severity
            severity = vuln.get('severity', 'UNKNOWN')
            stats['severity_counts'][severity] = stats['severity_counts'].get(severity, 0) + 1
            
            # Vulnerability type (Trivy usually gives CVEs, so type is mostly 'library' or 'os')
            # We don't have explicit type in our standardized finding, but we can infer or skip
            
            # Track packages
            pkg = vuln.get('package')
            if pkg and pkg != 'Unknown':
                unique_packages.add(pkg)
        
        stats['packages_scanned'] = len(unique_packages)
        
        return stats
    
    def _generate_html_report(self, scan_id: str, output_dir: str, findings: List[Dict], target: str) -> None:
        """Generate an HTML report for the Trivy scan"""
        try:
            from jinja2 import Environment, FileSystemLoader
            
            # Create a simple HTML report
            env = Environment(loader=FileSystemLoader('.'))
            template = env.get_template('templates/trivy_report.html')
            
            # Prepare data for the template
            stats = self._calculate_statistics(findings)
            
            # Render the template
            html_content = template.render(
                scan_id=scan_id,
                target=target,
                findings=findings,
                stats=stats,
                timestamp=time.strftime("%Y-%m-%d %H:%M:%S"),
                total_vulnerabilities=stats.get('total_vulnerabilities', 0)
            )
            
            # Write the HTML report
            with open(os.path.join(output_dir, f"{scan_id}_trivy.html"), 'w') as f:
                f.write(html_content)
                
        except Exception as e:
            self.logger.error(f"Error generating HTML report: {e}")
            # Create a simple HTML report as fallback
            with open(os.path.join(output_dir, f"{scan_id}_trivy.html"), 'w') as f:
                f.write(f"""
                <html>
                <head><title>Trivy Scan Report - {scan_id}</title></head>
                <body>
                    <h1>Trivy Scan Report</h1>
                    <p>Scan ID: {scan_id}</p>
                    <p>Target: {target}</p>
                    <p>Scan completed at: {time.strftime("%Y-%m-%d %H:%M:%S")}</p>
                    <p>Note: Detailed report could not be generated due to an error: {str(e)}</p>
                </body>
                </html>
                """)
            
            # Try to load the output file if it exists
            if os.path.exists(output_file):
                try:
                    with open(output_file, 'r') as f:
                        data = json.load(f)
                except (json.JSONDecodeError, Exception) as e:
                    data = {"error": f"Failed to parse Trivy output: {str(e)}"}
            else:
                data = {"error": "No output file generated by Trivy"}
            
            # Analyze results
            if isinstance(data, dict):
                # Standard Trivy output format
                results = data.get('Results', [])
                
                # Count vulnerabilities by severity
                severity_counts = {
                    'CRITICAL': 0,
                    'HIGH': 0,
                    'MEDIUM': 0,
                    'LOW': 0,
                    'UNKNOWN': 0
                }
                
                # Collect all vulnerabilities
                all_vulns = []
                for result in results:
                    for vuln in result.get('Vulnerabilities', []):
                        severity = vuln.get('Severity', 'UNKNOWN').upper()
                        if severity in severity_counts:
                            severity_counts[severity] += 1
                        else:
                            severity_counts['UNKNOWN'] += 1
                        all_vulns.append(vuln)
                
                total_vulns = sum(severity_counts.values())
                
                return {
                    "scan_id": scan_id,
                    "status": "completed",
                    "target": target,
                    "total_vulnerabilities": total_vulns,
                    "total_findings": total_vulns,  # Add for consistency
                    "vulnerabilities": all_vulns,  # Add full list
                    "severity_counts": severity_counts,
                    "critical": severity_counts['CRITICAL'],
                    "high": severity_counts['HIGH'],
                    "medium": severity_counts['MEDIUM'],
                    "low": severity_counts['LOW'],
                    "unknown": severity_counts['UNKNOWN'],
                    "results": data
                }
            else:
                return {
                    "scan_id": scan_id,
                    "status": "error",
                    "error": "Unexpected output format from Trivy",
                    "target": target,
                    "raw_output": str(data)
                }
            
        except Exception as e:
            return {
                "scan_id": scan_id,
                "status": "error",
                "error": str(e),
                "target": target
            }

# ==================== nikto_wrapper.py ====================
class NiktoScanner:
    def __init__(self, nikto_path: str = "nikto"):
        self.nikto_path = nikto_path

    async def scan(self, target: str, scan_id: str, options: Dict = None):
        options = options or {}
        
        # Ensure output directory exists
        os.makedirs("reports", exist_ok=True)
        
        # Prepare output file
        output_file = f"reports/{scan_id}_nikto.json"
        
        # Build the command
        cmd = [
            self.nikto_path,
            "-h", target,
            "-output", output_file,
            "-Format", "json",
          

        ]
        
        # Add -Pn flag if specified (Nmap specific, but included as per instruction)
        # Note: Nikto does not have a -Pn flag. This addition is based on the user's specific instruction
        # and the provided snippet which seems to be for an Nmap-like command.
        # If this is intended for Nmap, it should be in an NmapScanner class.
        if options.get('skip_host_discovery', False): # Using a generic option name for clarity
            cmd.append("-Pn") # This flag is Nmap specific. Nikto does not use -Pn.
        
        # Tuning options (x=0-9, 0=file upload, 1=interesting files, etc.)
        if options.get('tuning'):
            cmd.extend(["-Tuning", options['tuning']])
        else:
            # Default to a balanced scan (1-5)
            cmd.extend(["-Tuning", "x4"])
        
        # Plugins
        if options.get('plugins'):
            cmd.extend(["-Plugins", options['plugins']])
        
        # SSL/TLS options
        if options.get('ssl'):
            cmd.append("-ssl")
        
        # Port specification
        if options.get('port'):
            cmd.extend(["-p", str(options['port'])])
        
        # Timeout
        timeout = options.get('timeout', 7200)  # Default 120 minutes - EXTENDED
        
        # User agent
        if options.get('user_agent'):
            cmd.extend(["-useragent", options['user_agent']])
        
        # Authentication
        if options.get('auth'):
            cmd.extend(["-id", options['auth']])
        
        # Follow redirects
        if options.get('follow_redirects', True):
            cmd.append("-FollowRedirects")
        
        # Mutate (test for common file extensions)
        if options.get('mutate'):
            cmd.append("-mutate")

        
        try:
            # Run Nikto asynchronously
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            
            # Wait for the process to complete with timeout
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
            
            # Check if output file was created
            if not os.path.exists(output_file):
                return {
                    "scan_id": scan_id,
                    "status": "error",
                    "error": stderr.decode().strip() or "Nikto scan failed to produce output",
                    "target": target,
                    "exit_code": process.returncode
                }
            
            # Parse the JSON output
            try:
                with open(output_file, 'r') as f:
                    data = json.load(f)
                
                # Extract relevant information
                host = data.get('host', {})
                scan_details = data.get('scan', {})
                
                # Count findings by severity
                findings = {
                    'high': 0,
                    'medium': 0,
                    'low': 0,
                    'informational': 0
                }
                
                for item in scan_details.get('items', []):
                    severity = item.get('severity', 0)
                    if severity >= 2:
                        findings['high'] += 1
                    elif severity == 1:
                        findings['medium'] += 1
                    elif severity == 0:
                        findings['low'] += 1
                    else:
                        findings['informational'] += 1
                
                total_findings = sum(findings.values())
                
                return {
                    "scan_id": scan_id,
                    "status": "completed",
                    "target": target,
                    "host": host.get('hostname', target),
                    "ip": host.get('ip', ''),
                    "port": host.get('port', 80 if not options.get('ssl') else 443),
                    "total_findings": total_findings,
                    "findings": findings,
                    "high_risk": findings['high'],
                    "medium_risk": findings['medium'],
                    "low_risk": findings['low'],
                    "informational": findings['informational'],
                    "scan_duration": scan_details.get('time', ''),
                    "report_file": output_file
                }
                
            except (json.JSONDecodeError, Exception) as e:
                return {
                    "scan_id": scan_id,
                    "status": "error",
                    "error": f"Failed to parse Nikto output: {str(e)}",
                    "target": target,
                    "exit_code": process.returncode if process.returncode is not None else -1
                }
            
        except Exception as e:
            return {
                "scan_id": scan_id,
                "status": "error",
                "error": str(e),
                "target": target
            }



