import subprocess
import json
import os
import asyncio
from typing import Dict, List, Optional, Any
from pathlib import Path
import time
import logging

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger('NucleiScanner')

# Custom templates directory (for user-defined templates)
CUSTOM_TEMPLATES_DIR = "/root/nuclei-templates/custom"

# Default template categories for comprehensive scanning
# IMPORTANT: Use absolute paths for Docker compatibility
DEFAULT_TEMPLATE_CATEGORIES = [
    "/root/nuclei-templates/http/vulnerabilities",
    "/root/nuclei-templates/http/exposures",
    "/root/nuclei-templates/http/misconfiguration",
    "/root/nuclei-templates/http/default-logins",
    "/root/nuclei-templates/http/exposed-panels",
    "/root/nuclei-templates/http/fuzzing",
    "/root/nuclei-templates/http/takeovers",
    "/root/nuclei-templates/http/technologies",
    "/root/nuclei-templates/http/cves",
    "/root/nuclei-templates/network",
    "/root/nuclei-templates/dns",
    "/root/nuclei-templates/ssl",
    CUSTOM_TEMPLATES_DIR  # Include custom templates
]

# Scan profiles with different performance/coverage trade-offs
SCAN_PROFILES = {
    "quick": {
        "templates": [
            "/root/nuclei-templates/http/technologies",  # ALWAYS finds results
            "/root/nuclei-templates/http/vulnerabilities",
            "/root/nuclei-templates/http/exposures",
            "/root/nuclei-templates/http/misconfiguration",
            "/root/nuclei-templates/http/default-logins",
            "/root/nuclei-templates/http/exposed-panels",
            "/root/nuclei-templates/http/fuzzing",
            "/root/nuclei-templates/http/takeovers",
            CUSTOM_TEMPLATES_DIR  # Include custom templates
        ],
        "concurrency": 50,
        "rate_limit": 150,
        "timeout": 15
    },
    "standard": {
        "templates": [
            "/root/nuclei-templates/http/vulnerabilities",
            "/root/nuclei-templates/http/exposures",
            "/root/nuclei-templates/http/misconfiguration",
            "/root/nuclei-templates/http/default-logins",
            "/root/nuclei-templates/http/exposed-panels",
            "/root/nuclei-templates/http/fuzzing",
            "/root/nuclei-templates/http/takeovers",
            "/root/nuclei-templates/http/technologies",
            CUSTOM_TEMPLATES_DIR  # Include custom templates
        ],
        "concurrency": 50,
        "rate_limit": 150,
        "timeout": 15
    },
    "aggressive": {
        "templates": DEFAULT_TEMPLATE_CATEGORIES,  # All categories
        "concurrency": 75,
        "rate_limit": 200,
        "timeout": 15
    },
    "maximum": {
        "templates": [],  # Empty = use ALL templates
        "concurrency": 100,
        "rate_limit": 250,
        "timeout": 20
    }
}

class NucleiScanner:
    def __init__(self, nuclei_path: str = "nuclei"):
        self.nuclei_path = nuclei_path
        logger.info(f"[Nuclei] Initialized embedded Nuclei scanner")
    
    def _normalize_target(self, target: str) -> str:
        """
        Normalize target URL for Docker container access.
        Converts localhost/127.0.0.1 to host.docker.internal
        """
        original_target = target
        
        if 'localhost' in target.lower():
            target = target.replace('localhost', 'host.docker.internal')
            target = target.replace('Localhost', 'host.docker.internal')
            target = target.replace('LOCALHOST', 'host.docker.internal')
            logger.info(f"[Nuclei] Converted localhost to host.docker.internal: {target}")
        elif '127.0.0.1' in target:
            target = target.replace('127.0.0.1', 'host.docker.internal')
            logger.info(f"[Nuclei] Converted 127.0.0.1 to host.docker.internal: {target}")
        
        return target
    
    async def _update_templates(self) -> bool:
        """Update Nuclei templates to latest version"""
        try:
            logger.info("[Nuclei] Updating templates...")
            process = await asyncio.create_subprocess_exec(
                "nuclei", "-update-templates", "-silent",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            stdout, stderr = await process.communicate()
            
            if process.returncode == 0:
                logger.info("[Nuclei] Templates updated successfully")
                return True
            else:
                logger.warning(f"[Nuclei] Template update failed: {stderr.decode()}")
                return False
        except Exception as e:
            logger.error(f"[Nuclei] Error updating templates: {e}")
            return False
    
    async def _verify_templates(self) -> int:
        """Verify templates are loaded and return count"""
        try:
            process = await asyncio.create_subprocess_exec(
                "nuclei", "-tl", "-silent",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            stdout, stderr = await process.communicate()
            
            if process.returncode == 0:
                template_count = len(stdout.decode().strip().split('\n'))
                logger.info(f"[Nuclei] Verified {template_count} templates loaded")
                return template_count
            else:
                logger.warning("[Nuclei] Could not verify template count")
                return 0
        except Exception as e:
            logger.error(f"[Nuclei] Error verifying templates: {e}")
            return 0

    def _get_scan_profile(self, options: Dict) -> Dict:
        """Get scan profile configuration based on options"""
        scan_type = options.get('scan_type', 'aggressive').lower()
        
        # Return profile or default to aggressive
        profile = SCAN_PROFILES.get(scan_type, SCAN_PROFILES['aggressive'])
        logger.info(f"[Nuclei] Using scan profile: {scan_type}")
        
        return profile

    def _enhance_finding_severity(self, finding: Dict) -> Dict:
        """Enhance finding with better severity classification"""
        description = finding.get('description', '').lower()
        template_id = finding.get('template_id', '').lower()
        
        # Critical severity indicators
        critical_keywords = [
            'rce', 'remote code execution', 'arbitrary code',
            'sql injection', 'sqli', 'authentication bypass',
            'default credentials', 'unauthenticated',
            'arbitrary file upload', 'path traversal',
            'xxe', 'xml external entity'
        ]
        
        # High severity indicators
        high_keywords = [
            'xss', 'cross-site scripting', 'csrf',
            'ssrf', 'server-side request forgery',
            'lfi', 'local file inclusion',
            'rfi', 'remote file inclusion',
            'idor', 'insecure direct object',
            'privilege escalation', 'exposed admin'
        ]
        
        # Medium severity indicators
        medium_keywords = [
            'information disclosure', 'sensitive data',
            'directory listing', 'backup file',
            'debug mode', 'stack trace',
            'misconfiguration', 'weak cipher'
        ]
        
        # Check for severity upgrade
        current_severity = finding.get('severity', 'info').lower()
        
        if any(kw in description or kw in template_id for kw in critical_keywords):
            finding['severity'] = 'critical'
        elif any(kw in description or kw in template_id for kw in high_keywords):
            if current_severity not in ['critical']:
                finding['severity'] = 'high'
        elif any(kw in description or kw in template_id for kw in medium_keywords):
            if current_severity not in ['critical', 'high']:
                finding['severity'] = 'medium'
        
        return finding

    async def scan(self, target: str, scan_id: str, options: Dict = None) -> Dict[str, Any]:
        """
        Execute comprehensive Nuclei scan with aggressive configuration.
        
        Args:

        
        Returns:
            Dict containing scan results with findings
        """
        start_time = time.time()
        options = options or {}
        
        try:
            # Update templates if requested
            if options.get('update_templates', False):
                await self._update_templates()
            
            # Verify templates are loaded
            template_count = await self._verify_templates()
            if template_count == 0:
                logger.warning("[Nuclei] No templates found, updating...")
                await self._update_templates()
                template_count = await self._verify_templates()
            
            logger.info(f"[Nuclei] Starting scan with {template_count} templates available")
            
            # Normalize target for Docker
            target = self._normalize_target(target)
            
            # Prepare output directory and file
            reports_dir = Path("reports").absolute()
            reports_dir.mkdir(exist_ok=True)
            output_file = reports_dir / f"{scan_id}.jsonl"
            
            logger.info(f"[Nuclei] Scanning target: {target}")
            logger.info(f"[Nuclei] Output file: {output_file}")
            
            # Get scan profile
            profile = self._get_scan_profile(options)
            
            # This ensures we capture ALL output regardless of matches
            cmd = [
                "nuclei",
                "-u", target,
                "-jsonl",  # Output JSONL format to stdout
                # NO -json-export or -o flag - we capture stdout directly
            ]
            
            # Add template selection
            if options.get('templates'):
                # User-specified templates override profile
                logger.info(f"[Nuclei] Using custom templates: {options['templates']}")
                for t in options['templates']:
                    cmd.extend(["-t", t])
            elif profile['templates']:
                # Use profile templates
                logger.info(f"[Nuclei] Using profile templates: {len(profile['templates'])} categories")
                for t in profile['templates']:
                    cmd.extend(["-t", t])
            else:
                # Maximum mode - use ALL templates (no -t flag)
                logger.info("[Nuclei] Using ALL available templates (maximum coverage)")
            
            # Add tags if specified
            if options.get('tags'):
                logger.info(f"[Nuclei] Filtering by tags: {options['tags']}")
                cmd.extend(["-tags", options['tags']])
            
            # Add aggressive performance flags
            concurrency = options.get('concurrency', profile['concurrency'])
            rate_limit = options.get('rate_limit', profile['rate_limit'])
            timeout = options.get('timeout', profile['timeout'])
            
            cmd.extend([
                "-c", str(concurrency),              # Concurrent templates
                "-bulk-size", str(concurrency),      # Concurrent hosts
                "-rate-limit", str(rate_limit),      # Requests per second
                "-timeout", str(timeout),            # Request timeout
                "-retries", "2",                     # Retry failed requests
                "-severity", "critical,high,medium,low,info",  # All severities
            ])
            
            # Add additional flags for comprehensive scanning
            # NOTE: Removed -headless and -passive as they require Chrome browser libraries
            cmd.extend([
                "-include-rr",                       # Include request/response in output
            ])
            
            logger.info(f"[Nuclei] Command: {' '.join(cmd)}")
            logger.info(f"[Nuclei] Configuration: concurrency={concurrency}, rate_limit={rate_limit}, timeout={timeout}")
            
            # Execute scan
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            
            scan_timeout = options.get('scan_timeout', 1800)  # 30 minutes default
            
            try:
                stdout, stderr = await asyncio.wait_for(
                    process.communicate(),
                    timeout=scan_timeout
                )
                
                stdout_text = stdout.decode('utf-8', errors='ignore') if stdout else ""
                stderr_text = stderr.decode('utf-8', errors='ignore') if stderr else ""
                
                logger.info(f"[Nuclei] Process finished. Return code: {process.returncode}")
                logger.info(f"[Nuclei] Stdout length: {len(stdout_text)} bytes")
                logger.info(f"[Nuclei] Stderr length: {len(stderr_text)} bytes")
                
            except asyncio.TimeoutError:
                process.kill()
                logger.error(f"[Nuclei] Scan timed out after {scan_timeout}s")
                return {
                    "scan_id": scan_id,
                    "status": "error",
                    "error": f"Timeout after {scan_timeout}s",
                    "findings": [],
                    "total_findings": 0
                }
            
            # INTELLIGENT PARSING: Parse findings from stdout (JSONL format)
            findings = []
            
            if stdout_text:
                for line_num, line in enumerate(stdout_text.split('\n'), 1):
                    line = line.strip()
                    if not line:
                        continue
                    
                    # Try to parse as JSON
                    try:
                        result = json.loads(line)
                        
                        # Check if it's a finding (has template or info field)
                        if "template" in result or "info" in result:
                            info = result.get("info", {})
                            
                            finding = {
                                "type": info.get("name", "Unknown"),
                                "severity": (info.get("severity", "info") or "info").lower(),
                                "description": info.get("description") or "No description",
                                "template_id": result.get("template-id", result.get("templateID", "unknown")),
                                "host": result.get("host", target),
                                "matched_at": result.get("matched-at", result.get("matched_at", "")),
                                "matcher_name": result.get("matcher-name", ""),
                            }
                            
                            # Add optional fields
                            if "curl-command" in result:
                                finding["curl_command"] = result["curl-command"]
                            if "tags" in info:
                                finding["tags"] = info["tags"]
                            if "classification" in info:
                                finding["classification"] = info["classification"]
                            if "reference" in info:
                                finding["references"] = info["reference"]
                            
                            # Enhance severity
                            finding = self._enhance_finding_severity(finding)
                            
                            # Clean empty fields
                            finding = {k: v for k, v in finding.items() if v}
                            
                            findings.append(finding)
                            logger.info(f"[Nuclei] Found: [{finding.get('severity', 'unknown').upper()}] {finding.get('type', 'Unknown')}")
                            
                    except json.JSONDecodeError:
                        # Not JSON, skip
                        continue
            
            # Save raw output for debugging
            debug_file = reports_dir / f"{scan_id}_debug.txt"
            try:
                with open(debug_file, 'w', encoding='utf-8') as f:
                    f.write("=== STDOUT ===\n")
                    f.write(stdout_text)
                    f.write("\n\n=== STDERR ===\n")
                    f.write(stderr_text)
                logger.info(f"[Nuclei] Debug output saved to: {debug_file}")
            except Exception as e:
                logger.warning(f"[Nuclei] Could not save debug output: {e}")
            
            logger.info(f"[Nuclei] Parsed {len(findings)} findings from stdout")
            
            # Calculate execution time
            execution_time = time.time() - start_time
            
            # Build result summary
            severity_counts = {}
            for f in findings:
                sev = f.get('severity', 'unknown')
                severity_counts[sev] = severity_counts.get(sev, 0) + 1
            
            logger.info(f"[Nuclei] Scan completed in {execution_time:.2f}s")
            logger.info(f"[Nuclei] Findings by severity: {severity_counts}")
            
            return {
                "scan_id": scan_id,
                "status": "completed",
                "target": target,
                "findings": findings,
                "total_findings": len(findings),
                "execution_time": execution_time,
                "template_count": template_count,
                "severity_breakdown": severity_counts,
                "scan_profile": options.get('scan_type', 'aggressive'),
                "stdout_length": len(stdout_text) if stdout_text else 0,
                "stderr_length": len(stderr_text) if stderr_text else 0
            }

        except Exception as e:
            logger.error(f"[Nuclei] Critical error: {e}", exc_info=True)
            return {
                "scan_id": scan_id,
                "status": "error",
                "error": str(e),
                "findings": [],
                "total_findings": 0,
                "execution_time": time.time() - start_time
            }
