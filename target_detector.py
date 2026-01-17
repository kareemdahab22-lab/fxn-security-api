"""
Target Type Detection and Scanner Compatibility Module
Automatically detects target types and determines compatible scanners
"""
import re
import socket
from typing import Dict, List, Tuple, Optional
from urllib.parse import urlparse
import ipaddress
import logging

logger = logging.getLogger(__name__)


class TargetType:
    """Target type constants"""
    URL = "url"
    IP = "ip"
    DOMAIN = "domain"
    CONTAINER_IMAGE = "container_image"
    FILESYSTEM = "filesystem"
    REPOSITORY = "repository"
    UNKNOWN = "unknown"


class TargetDetector:
    """Detect target type and determine compatible scanners"""
    
    def __init__(self):
        self.logger = logging.getLogger('TargetDetector')
        
        # Scanner compatibility matrix
        self.scanner_compatibility = {
            TargetType.URL: ["zap", "nuclei", "nikto", "nmap"],
            TargetType.IP: ["nmap", "nuclei"],
            TargetType.DOMAIN: ["nmap", "nuclei", "nikto"],
            TargetType.CONTAINER_IMAGE: ["trivy"],
            TargetType.FILESYSTEM: ["trivy"],
            TargetType.REPOSITORY: ["trivy", "nuclei"],
            TargetType.UNKNOWN: []
        }
    
    def detect_target_type(self, target: str) -> Tuple[str, Dict]:
        """
        Detect the type of target
        
        Args:
            target: Target string to analyze
            
        Returns:
            Tuple of (target_type, metadata_dict)
        """
        target = target.strip()
        metadata = {}
        
        # Check for URL
        if self._is_url(target):
            parsed = urlparse(target)
            metadata = {
                "scheme": parsed.scheme or "http",
                "hostname": parsed.hostname,
                "port": parsed.port,
                "path": parsed.path,
                "original": target
            }
            return TargetType.URL, metadata
        
        # Check for IP address
        if self._is_ip(target):
            metadata = {
                "ip": target,
                "version": "ipv4" if ":" not in target else "ipv6"
            }
            return TargetType.IP, metadata
        
        # Check for container image
        if self._is_container_image(target):
            parts = target.split(":")
            metadata = {
                "image": parts[0],
                "tag": parts[1] if len(parts) > 1 else "latest",
                "registry": self._extract_registry(target)
            }
            return TargetType.CONTAINER_IMAGE, metadata
        
        # Check for filesystem path
        if self._is_filesystem_path(target):
            metadata = {
                "path": target,
                "absolute": target.startswith("/") or ":\\" in target
            }
            return TargetType.FILESYSTEM, metadata
        
        # Check for repository URL
        if self._is_repository(target):
            metadata = {
                "repo_url": target,
                "provider": self._detect_repo_provider(target)
            }
            return TargetType.REPOSITORY, metadata
        
        # Check for domain name
        if self._is_domain(target):
            metadata = {
                "domain": target,
                "resolved_ip": self._resolve_domain(target)
            }
            return TargetType.DOMAIN, metadata
        
        # Unknown type
        self.logger.warning(f"Could not detect type for target: {target}")
        return TargetType.UNKNOWN, {"original": target}
    
    def get_compatible_scanners(self, target_type: str) -> List[str]:
        """Get list of compatible scanners for a target type"""
        return self.scanner_compatibility.get(target_type, [])
    
    def get_trivy_scan_mode(self, target_type: str, target: str) -> str:
        """
        Determine the appropriate Trivy scan mode based on target type
        
        Returns:
            Trivy scan mode (image, fs, repo, config, etc.)
        """
        mode_mapping = {
            TargetType.URL: "config",  # Scan web server config
            TargetType.CONTAINER_IMAGE: "image",
            TargetType.FILESYSTEM: "fs",
            TargetType.REPOSITORY: "repo",
            TargetType.IP: "config",
            TargetType.DOMAIN: "config"
        }
        
        return mode_mapping.get(target_type, "image")
    
    def _is_url(self, target: str) -> bool:
        """Check if target is a URL"""
        url_pattern = re.compile(
            r'^(https?|ftp)://'  # Protocol
            r'([a-zA-Z0-9.-]+)'   # Domain
            r'(:[0-9]+)?'         # Optional port
            r'(/.*)?$'            # Optional path
        )
        return bool(url_pattern.match(target))
    
    def _is_ip(self, target: str) -> bool:
        """Check if target is an IP address"""
        try:
            ipaddress.ip_address(target)
            return True
        except ValueError:
            return False
    
    def _is_container_image(self, target: str) -> bool:
        """Check if target is a container image name"""
        # Pattern: [registry/]image[:tag]
        image_pattern = re.compile(
            r'^([a-z0-9.-]+/)?'      # Optional registry
            r'[a-z0-9._-]+'          # Image name
            r'(:[a-z0-9._-]+)?$',    # Optional tag
            re.IGNORECASE
        )
        
        # Common image patterns
        if "/" in target or ":" in target:
            # Check for common registries
            registries = ["docker.io", "gcr.io", "quay.io", "ghcr.io", "registry"]
            if any(reg in target.lower() for reg in registries):
                return True
            
            # Check pattern
            if image_pattern.match(target):
                # Exclude URLs
                if not target.startswith("http"):
                    return True
        
        # Common base images
        common_images = ["alpine", "ubuntu", "debian", "nginx", "redis", "postgres", "mysql", "node", "python"]
        if any(target.lower().startswith(img) for img in common_images):
            return True
        
        return False
    
    def _is_filesystem_path(self, target: str) -> bool:
        """Check if target is a filesystem path"""
        # Unix absolute path
        if target.startswith("/"):
            return True
        
        # Windows path
        if re.match(r'^[A-Za-z]:\\', target):
            return True
        
        # Relative path with directory indicators
        if target.startswith("./") or target.startswith("../"):
            return True
        
        return False
    
    def _is_repository(self, target: str) -> bool:
        """Check if target is a repository URL"""
        repo_patterns = [
            r'github\.com',
            r'gitlab\.com',
            r'bitbucket\.org',
            r'\.git$'
        ]
        
        return any(re.search(pattern, target, re.IGNORECASE) for pattern in repo_patterns)
    
    def _is_domain(self, target: str) -> bool:
        """Check if target is a domain name"""
        domain_pattern = re.compile(
            r'^([a-z0-9]+(-[a-z0-9]+)*\.)+[a-z]{2,}$',
            re.IGNORECASE
        )
        return bool(domain_pattern.match(target))
    
    def _extract_registry(self, image: str) -> Optional[str]:
        """Extract registry from container image name"""
        if "/" in image:
            parts = image.split("/")
            if "." in parts[0] or ":" in parts[0]:
                return parts[0]
        return "docker.io"  # Default registry
    
    def _detect_repo_provider(self, repo_url: str) -> str:
        """Detect repository provider"""
        if "github.com" in repo_url.lower():
            return "github"
        elif "gitlab.com" in repo_url.lower():
            return "gitlab"
        elif "bitbucket.org" in repo_url.lower():
            return "bitbucket"
        return "unknown"
    
    def _resolve_domain(self, domain: str) -> Optional[str]:
        """Resolve domain to IP address"""
        try:
            ip = socket.gethostbyname(domain)
            return ip
        except socket.gaierror:
            self.logger.warning(f"Could not resolve domain: {domain}")
            return None
    
    def prepare_target_for_scanner(self, scanner_name: str, target: str, target_type: str, metadata: Dict) -> Tuple[str, Dict]:
        """
        Prepare target and options for a specific scanner
        
        Args:
            scanner_name: Name of the scanner
            target: Original target string
            target_type: Detected target type
            metadata: Target metadata
            
        Returns:
            Tuple of (prepared_target, scanner_options)
        """
        options = {}
        prepared_target = target
        
        if scanner_name == "trivy":
            # Set appropriate scan mode
            options["scan_type"] = self.get_trivy_scan_mode(target_type, target)
            
            # For URLs, we might need to convert to a scannable format
            if target_type == TargetType.URL:
                # Trivy can't directly scan URLs, so we note this
                options["note"] = "URL scanning via config mode"
        
        elif scanner_name == "nmap":
            # Extract hostname/IP for nmap
            if target_type == TargetType.URL:
                prepared_target = metadata.get("hostname", target)
                if metadata.get("port"):
                    options["ports"] = str(metadata["port"])
            elif target_type == TargetType.DOMAIN:
                prepared_target = metadata.get("resolved_ip") or target
        
        elif scanner_name == "nikto":
            # Ensure URL format for Nikto
            if target_type == TargetType.IP:
                prepared_target = f"http://{target}"
            elif target_type == TargetType.DOMAIN:
                prepared_target = f"http://{target}"
        
        elif scanner_name == "nuclei":
            # Nuclei works with URLs and IPs
            if target_type == TargetType.IP:
                prepared_target = f"http://{target}"
        
        return prepared_target, options


# Global instance
target_detector = TargetDetector()
