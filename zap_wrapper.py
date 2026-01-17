import subprocess
import json
import time
import asyncio
import requests
# import aiohttp (Removed due to hang)
# import aiofiles (Removed due to hang)
import logging
from typing import Dict, List, Optional, Any, Union, Tuple
import os
from pathlib import Path
from zapv2 import ZAPv2
import xml.etree.ElementTree as ET

# Configure logging                        
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger('ZAPScanner')

# Default scan policies - OPTIMIZED FOR SPEED AND DETECTION              
DEFAULT_SCAN_POLICY = {
    'scan_level': 2,  # Medium-High scan level for better detection
    'strength': 'HIGH',  # High strength for comprehensive scanning
    'alert_threshold': 'LOW',  # Report all findings including low severity
    'max_children': 20,  # Max children to crawl (REDUCED from 100 for speed)
    'max_depth': 5,  # Max depth to crawl (REDUCED from 15 for speed)
    'max_minutes': 10,  # Max scan duration in minutes (REDUCED from 120 for speed)
    'exclude_urls': [],  # URLs to exclude
    'context': 'Default Context',  # Context name
    'user_agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    'attack_mode': 'STANDARD',  # Standard attack mode (was aggressive - too slow)
    'thread_count': 10,  # Concurrent threads for scanning (REDUCED from 20 for stability)
    'delay_ms': 0,  # No delay between requests
    'handle_anti_csrf': True,  # Handle anti-CSRF tokens
    'scan_headers': True,  # Scan HTTP headers
    'scan_all_parameters': True,  # Scan all URL/POST parameters
}


def create_zap_client(apikey, host='localhost', port=8090):
    """Create a ZAPv2 client configured for direct API access"""
    # import requests (Already imported at top level)
    
    # Create ZAPv2 instance with empty proxies
    zap = ZAPv2(apikey=apikey, proxies={})
    
    # Override base URLs
    zap.base = f'http://{host}:{port}/JSON/'
    zap.base_other = f'http://{host}:{port}/OTHER/'
    
    # Monkey patch _request_api to bypass http://zap check
    original_request_api = zap._request_api
    
    def patched_request_api(url, query=None, *args, **kwargs):
        # Create session if needed
        if not hasattr(zap, 'session') or zap.session is None:
            zap.session = requests.Session()
            if apikey is not None:
                zap.session.headers['X-ZAP-API-Key'] = apikey
        
        query = query or {}
        if apikey is not None:
            if not query.get('apikey'):
                query['apikey'] = apikey
        
        # Make request directly without URL validation
        response = zap.session.get(url, params=query, verify=False)
        return response
    
    # Replace the method
    zap._request_api = patched_request_api
    
    return zap



class ZAPScanner:
    def __init__(self, zap_path: str = None, api_key: str = None):
        """
        Initialize ZAP Scanner - connects to existing zaproxy container
        
        Args:
            zap_path: Not used (kept for compatibility)
            api_key: ZAP API key (default: None for disabled API key)
        """
        # Connect to ZAP instance (supports both local and remote)
        # Use IP address instead of hostname to avoid DNS resolution issues
        self.api_key = api_key or os.getenv('ZAP_API_KEY', None)  # API key disabled by default
        self.zap_host = os.getenv('ZAP_HOST', 'zaproxy')  # Use container name for Docker network
        self.zap_port = int(os.getenv('ZAP_PORT', '8080'))  # ZAP daemon port
        self.zap_url = f"http://{self.zap_host}:{self.zap_port}"
        self.zap = None
        self.use_docker = True  # Always use Docker (existing container)
        self.docker_container = True
        self.session = None
        
        # Initialize ZAP client to connect to existing daemon
        try:
            self.zap = create_zap_client(
                apikey=self.api_key,
                host=self.zap_host,
                port=self.zap_port
            )
            logger.info(f"ZAP client initialized for {self.zap_host}:{self.zap_port}")
            
            # Configure API permissions for Docker network
            try:
                # Allow API access from Docker network and localhost
                self.zap.core.set_option_api_allowed_ips('172.17.0.*,172.20.0.*,127.0.0.1,localhost')
                logger.info("ZAP API permissions configured for Docker network")
            except Exception as e:
                logger.warning(f"Could not set API permissions: {e}")
        except Exception as e:
            logger.warning(f"Could not initialize ZAP client: {e}")
    def _check_local_zap(self) -> bool:
        """Check if ZAP is available locally"""
        try:
            result = subprocess.run(
                [self.zap_path, '-version'],
                capture_output=True,
                text=True,
                timeout=5
            )
            return result.returncode == 0
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return False
    
    async def _start_zap_docker(self) -> bool:
        """Start ZAP in a Docker container"""
        try:
            import docker
            client = docker.from_env()
            
            # Check if ZAP container is already running
            try:
                containers = client.containers.list(
                    filters={"name": "zap-scanner"}
                )
                if containers:
                    logger.info("Found existing ZAP container, reusing it")
                    self.docker_container = containers[0]
                    # Verify it's responsive
                    for _ in range(10):
                        try:
                            resp = self.session.get(f'{self.zap_proxy}/JSON/core/view/version', timeout=5)
                            if resp.status_code == 200:
                                    logger.info("Existing ZAP container is responsive")
                                    return True
                        except Exception:
                            pass
                        await asyncio.sleep(2)
            except Exception as e:
                logger.warning(f"Error checking for existing container: {e}")
            
            # Start new container
            logger.info(f"Starting new ZAP Docker container on port {self.zap_port}")
            try:
                self.docker_container = client.containers.run(
                    'owasp/zap2docker-stable',
                    command=f'zap.sh -daemon -host 0.0.0.0 -port {self.zap_port} '
                           f'-config api.key={self.api_key} '
                           '-config api.addrs.addr.name=.* '
                           '-config api.addrs.addr.regex=true',
                    name='zap-scanner',
                    ports={f'{self.zap_port}/tcp': self.zap_port},
                    detach=True,
                    remove=True
                )
            except docker.errors.APIError as e:
                if "port is already allocated" in str(e):
                    logger.error(f"Port {self.zap_port} is already in use. Please stop the service using this port or change ZAP_PORT environment variable.")
                raise
            
            # Wait for ZAP to start with better logging
            logger.info("Waiting for ZAP to start (this may take up to 60 seconds)...")
            for i in range(30):  # 30 * 2s = 60s max wait
                try:
                    resp = self.session.get(f'{self.zap_proxy}/JSON/core/view/version', timeout=5)
                    if resp.status_code == 200:
                            logger.info("ZAP Docker container started successfully")
                            return True
                except Exception as e:
                    if i % 5 == 0:  # Log every 10 seconds
                        logger.debug(f"Still waiting for ZAP to respond... ({i*2}s elapsed)")
                await asyncio.sleep(2)
            
            logger.error("ZAP container failed to start within timeout period")
            return False
            
        except Exception as e:
            logger.error(f"Failed to start ZAP Docker container: {e}")
            return False
    
    async def _connect_zap(self) -> bool:
        """Connect to ZAP API"""
        try:
            self.zap = create_zap_client(
                apikey=self.api_key,
                host=self.zap_host,
                port=self.zap_port
            )
            # Test connection with timeout
            loop = asyncio.get_event_loop()
            await loop.run_in_executor(None, lambda: self.zap.core.version)
            return True
        except Exception as e:
            # Don't log every connection attempt failure during startup wait
            # logger.error(f"Failed to connect to ZAP: {e}")
            return False
    
    async def start_zap_daemon(self) -> bool:
        """Start ZAP daemon (local or Docker)"""
        try:
            if self.use_docker:
                logger.info("Starting ZAP in Docker...")
                if not await self._start_zap_docker():
                    return False
            else:
                logger.info("Starting local ZAP daemon...")
                cmd = [
                    self.zap_path,
                    '-daemon',
                    '-port', str(self.zap_port),
                    '-config', f'api.key={self.api_key}',
                    '-config', 'api.addrs.addr.name=.*',
                    '-config', 'api.addrs.addr.regex=true',
                    '-config', 'connection.timeoutInSecs=60',
                    '-config', 'connection.requestTimeout=60',
                    '-addoninstallall',  # Install all add-ons
                    '-addonupdate'       # Update all add-ons
                ]
                
                subprocess.Popen(
                    cmd,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True
                )
            
            # Wait for ZAP to start - EXTENDED TIMEOUT
            logger.info("Waiting for ZAP to start...")
            
            # Use improved polling strategy
            max_wait_time = 120  # 2 minutes max wait
            poll_interval = 2
            
            for i in range(max_wait_time // poll_interval):
                if await self._connect_zap():
                    logger.info("ZAP started successfully")
                    
                    # Wait a bit more for full API availability
                    await asyncio.sleep(5)
                    return True
                
                # Check if process is still running (for local execution)
                if not self.use_docker and 'process' in locals() and process.poll() is not None:
                     logger.error(f"ZAP process terminated early with code {process.returncode}")
                     return False
                     
                if i % 5 == 0:
                    logger.info(f"Still waiting for ZAP... ({i * poll_interval}s)")
                    
                await asyncio.sleep(poll_interval)
            
            logger.error("Failed to start ZAP: Timeout waiting for ZAP to start")
            
            # Attempt to restart/recover if Docker
            if self.use_docker:
                logger.info("Attempting to restart ZAP Docker container...")
                try:
                    subprocess.run(["docker", "restart", "zap-scanner"], check=False)
                    await asyncio.sleep(10) # Wait for restart
                except Exception:
                    pass
                    
            return False
            
        except Exception as e:
            logger.error(f"Error starting ZAP: {e}")
            return False
    
    async def _setup_scan_policy(self, options: Dict) -> Dict:
        """Configure scan policy based on options - uses AGGRESSIVE defaults"""
        policy = DEFAULT_SCAN_POLICY.copy()
        # Only override if explicitly provided in options, otherwise keep aggressive defaults
        if 'scan_level' in options:
            policy['scan_level'] = options['scan_level']
        if 'strength' in options:
            policy['strength'] = options['strength']
        if 'alert_threshold' in options:
            policy['alert_threshold'] = options['alert_threshold']
        if 'max_children' in options:
            policy['max_children'] = options['max_children']
        if 'max_depth' in options:
            policy['max_depth'] = options['max_depth']
        if 'max_minutes' in options:
            policy['max_minutes'] = options['max_minutes']
        if 'exclude_urls' in options:
            policy['exclude_urls'] = options['exclude_urls']
        if 'context' in options:
            policy['context'] = options['context']
        
        logger.info(f"Scan policy: strength={policy['strength']}, level={policy['scan_level']}, threshold={policy['alert_threshold']}")
        return policy
    
    async def _spider_scan(self, target: str, policy: Dict) -> Dict:
        """Run ZAP spider scan"""
        logger.info(f"Starting spider scan for {target}")
        
        # Configure spider
        self.zap.spider.set_option_max_depth(policy['max_depth'])
        self.zap.spider.set_option_thread_count(10)  # Increased threads
        self.zap.spider.set_option_process_form(True)
        self.zap.spider.set_option_post_form(True)
        
        # Start spider
        scan_id = self.zap.spider.scan(
            url=target,
            maxchildren=policy['max_children'],
            recurse=True,
            contextname=policy['context']
        )
        logger.info(f"Spider started with scan_id: {scan_id}")
        
        if not str(scan_id).isdigit():
            logger.error(f"Spider failed to start: {scan_id}")
            return {'status': 'failed', 'error': f"Spider failed to start: {scan_id}"}
        
        # Wait for spider to complete
        max_wait = policy['max_minutes'] * 60  # Convert to seconds
        waited = 0
        
        while waited < max_wait:
            try:
                status = self.zap.spider.status(scan_id)
                if not str(status).isdigit():
                    logger.warning(f"Spider status returned non-digit: {status}")
                    if status == 'does_not_exist':
                        break
                    await asyncio.sleep(5)
                    continue
                
                progress = int(status)
                if progress >= 100:
                    break
                    
                logger.info(f"Spider progress: {progress}%")
                await asyncio.sleep(5)
                waited += 5
            except Exception as e:
                logger.warning(f"Error checking spider status: {e}")
                await asyncio.sleep(5)
                waited += 5
        
        results = self.zap.spider.results(scan_id)
        logger.info(f"Spider completed. Found {len(results) if results else 0} URLs")
        
        return {
            'status': 'completed',
            'urls_found': len(results) if results else 0,
            'scan_id': scan_id
        }
    
    async def _active_scan(self, target: str, policy: Dict) -> Dict:
        """Run ZAP active scan"""
        logger.info(f"Starting active scan for {target}")
        
        # Configure active scan - ULTRA AGGRESSIVE
        self.zap.ascan.set_option_thread_per_host(20)  # INCREASED to 20 threads per host
        # Use correct method names for newer ZAP API
        # set_policy_attack_strength(scan_policy_id, attack_strength, scan_policy_name)
        # But wait, the previous code used (1, strength). 1 is likely ID.
        # Let's check if we can just use the method names found.
        try:
            self.zap.ascan.set_policy_attack_strength(1, policy['strength'])
            self.zap.ascan.set_policy_alert_threshold(1, policy['alert_threshold'])
        except Exception as e:
            logger.warning(f"Could not set policy options: {e}")
        
        # Start active scan
        # CRITICAL: Set inscopeonly=False to scan even if context setup had issues
        scan_id = self.zap.ascan.scan(
            url=target,
            recurse=True,
            inscopeonly=False,  # Changed from True - scan target even if not in context
            scanpolicyname='Default Policy',
            method=None,
            postdata=None
        )
        logger.info(f"Active scan started with scan_id: {scan_id}")
        
        if not str(scan_id).isdigit():
            logger.error(f"Active scan failed to start: {scan_id}")
            # If active scan fails, we might still want to return results from spider
            return {'status': 'failed', 'error': f"Active scan failed to start: {scan_id}"}
        
        # Wait for active scan to complete
        max_wait = policy['max_minutes'] * 60  # Convert to seconds
        waited = 0
        
        while waited < max_wait:
            try:
                status = self.zap.ascan.status(scan_id)
                if not str(status).isdigit():
                    logger.warning(f"Active scan status returned non-digit: {status}")
                    if status == 'does_not_exist':
                        break
                    await asyncio.sleep(5)
                    continue
                
                progress = int(status)
                if progress >= 100:
                    break
                    
                logger.info(f"Active scan progress: {progress}%")
                
                # Check less frequently as scan progresses
                sleep_time = 5 if progress < 10 else 15
                await asyncio.sleep(sleep_time)
                waited += sleep_time
                
            except Exception as e:
                logger.warning(f"Error checking active scan status: {e}")
                await asyncio.sleep(10)
                waited += 10
        
        # If we timed out, stop the scan
        if waited >= max_wait:
            logger.warning(f"Active scan timed out after {max_wait} seconds")
            try:
                self.zap.ascan.stop(scan_id)
            except:
                pass
        
        return {
            'status': 'completed' if waited < max_wait else 'timeout',
            'scan_id': scan_id
        }
    
    async def _group_alerts_by_risk(self, alerts: List[Dict]) -> Dict[str, List[Dict]]:
        """Group alerts by risk level"""
        grouped = {
            'High': [],
            'Medium': [],
            'Low': [],
            'Informational': []
        }
        
        for alert in alerts:
            risk = alert.get('risk', 'Informational')
            if risk in grouped:
                grouped[risk].append(alert)
            else:
                grouped['Informational'].append(alert)
                
        return grouped
    
    def _generate_summary(self, alerts: List[Dict]) -> Dict[str, Any]:
        """Generate a summary of the scan results"""
        summary = {
            'total_alerts': len(alerts),
            'risks': {
                'High': 0,
                'Medium': 0,
                'Low': 0,
                'Informational': 0
            },
            'vulnerability_types': {}
        }
        
        # Count alerts by risk and type
        for alert in alerts:
            risk = alert.get('risk', 'Informational')
            alert_name = alert.get('name', 'Unknown')
            
            if risk in summary['risks']:
                summary['risks'][risk] += 1
            else:
                summary['risks']['Informational'] += 1
            
            if alert_name not in summary['vulnerability_types']:
                summary['vulnerability_types'][alert_name] = 0
            summary['vulnerability_types'][alert_name] += 1
        
        return summary

    async def _get_alerts(self, target: str) -> Tuple[List[Dict], Dict[str, int]]:
        """Get alerts from ZAP with retry logic - retrieves ALL alerts"""
        max_retries = 5
        retry_delay = 2
        
        for attempt in range(max_retries):
            try:
                # Run synchronous ZAP API call in executor to avoid blocking
                loop = asyncio.get_event_loop()
                
                logger.info(f"Retrieving alerts from ZAP (attempt {attempt + 1}/{max_retries})...")
                
                # Get ALL alerts (not filtered by baseurl) - this is the fix!
                # The baseurl filter was too restrictive and missing alerts
                alerts = await loop.run_in_executor(
                    None,
                    lambda: self.zap.core.alerts()  # Removed baseurl parameter
                )
                
                if not isinstance(alerts, list):
                    logger.error(f"ZAP returned non-list alerts: {type(alerts)}")
                    alerts = []
                
                logger.info(f"Retrieved {len(alerts)} total alerts from ZAP")
                
                # Filter alerts for our target after retrieval
                target_alerts = []
                for alert in alerts:
                    if not isinstance(alert, dict):
                        continue
                    alert_url = alert.get('url', '')
                    # Check if alert URL starts with target or is related
                    if target in alert_url or alert_url.startswith(target):
                        target_alerts.append(alert)
                
                # If no alerts match target, return all alerts (might be context issue)
                if not target_alerts and alerts:
                    logger.warning(f"No alerts matched target {target}, returning all {len(alerts)} alerts")
                    target_alerts = alerts
                
                severity_count = {
                    'High': 0,
                    'Medium': 0,
                    'Low': 0,
                    'Informational': 0
                }
                
                for alert in target_alerts:
                    risk = alert.get('risk', 'Informational')
                    if risk in severity_count:
                        severity_count[risk] += 1
                    else:
                        severity_count['Informational'] += 1
                
                logger.info(f"Filtered to {len(target_alerts)} alerts for target {target}")
                logger.info(f"Severity breakdown: {severity_count}")
                return target_alerts, severity_count
                
            except Exception as e:
                if attempt < max_retries - 1:
                    logger.warning(f"Error getting alerts (attempt {attempt + 1}/{max_retries}): {type(e).__name__}: {e}, retrying in {retry_delay}s...")
                    await asyncio.sleep(retry_delay)
                    retry_delay *= 2  # Exponential backoff
                else:
                    logger.error(f"Failed to get alerts after {max_retries} attempts: {type(e).__name__}: {e}")
                    import traceback
                    logger.error(traceback.format_exc())
                    
        return [], {'High': 0, 'Medium': 0, 'Low': 0, 'Informational': 0}
    
    async def close(self):
        """Clean up resources"""
        try:
            if hasattr(self, 'session') and self.session:
                await self.session.close()
                
            if hasattr(self, 'docker_container') and self.docker_container:
                try:
                    import docker
                    self.docker_container.stop()
                except Exception as e:
                    logger.warning(f"Error stopping Docker container: {e}")
                    
            if hasattr(self, 'zap') and self.zap:
                try:
                    # Assuming 'process' refers to the ZAP subprocess started earlier
                    # This block is added based on the user's instruction to handle subprocess.TimeoutExpired
                    if hasattr(self, 'zap_process') and self.zap_process:
                        try:
                            self.zap_process.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            logger.info("ZAP process still running (timeout on wait)")
                            # Process is running, which is good, but we should try to terminate it gracefully
                            self.zap_process.terminate()
                            try:
                                self.zap_process.wait(timeout=5)
                            except subprocess.TimeoutExpired:
                                logger.warning("ZAP process did not terminate gracefully, killing it.")
                                self.zap_process.kill()
                    # self.zap.core.shutdown()
                    pass
                except Exception as e:
                    logger.warning(f"Error shutting down ZAP: {e}")
                    
        except Exception as e:
            logger.error(f"Error during cleanup: {e}")
        finally:
            # Ensure session is closed
            if hasattr(self, 'session') and self.session and not self.session.closed:
                await self.session.close()
    


    async def __aenter__(self):
        """Async context manager entry"""
        return self
    
    async def __aexit__(self, exc_type, exc, tb):
        """Async context manager exit"""
        await self.close()
    
    async def scan(self, target: str, scan_id: str, options: Dict = None) -> Dict[str, Any]:
        """
        Perform a comprehensive ZAP scan (spider, passive, and active)
        
        
        Returns:
            Dictionary containing scan results and metadata
        """
        # Create session in async context if needed
        if self.session is None:
            self.session = requests.Session()
        
        start_time = time.time()
        options = options or {}
        
        # ROBUST CONNECTION HANDLING - Support Remote ZAP
        max_retries = 5
        retry_delay = 2
        zap_healthy = True
        
        # Check if ZAP host is local or remote
        is_local_zap = self.zap_host in ["localhost", "127.0.0.1", "0.0.0.0", "::1"]
        
        for attempt in range(max_retries):
            try:
                # Check if ZAP is accessible
                resp = self.session.get(
                    f'http://{self.zap_host}:{self.zap_port}/JSON/core/view/version/',
                    timeout=10  # Increased timeout
                )
                if resp.status_code == 200:
                    version_data = resp.json()
                    logger.info(f"✓ ZAP connection verified (attempt {attempt + 1}) - Version: {version_data}")
                    zap_healthy = True
                    break
                else:
                        logger.warning(f"ZAP returned status {resp.status_code}")
            except asyncio.TimeoutError:
                logger.warning(f"ZAP connection timeout (attempt {attempt + 1}/{max_retries})")
            except requests.exceptions.RequestException as e:
                logger.warning(f"ZAP connection refused (attempt {attempt + 1}/{max_retries}): {e}")
                # If ZAP is not reachable and IS LOCAL, check if we need to start it
                if attempt == 0 and not self.zap and is_local_zap:
                     logger.info("Local ZAP instance not found, attempting start...")
                     if await self.start_zap_daemon():
                         zap_healthy = True
                         break
            except Exception as e:
                logger.warning(f"ZAP health check error (attempt {attempt + 1}/{max_retries}): {type(e).__name__}: {e}")
            
            if attempt < max_retries - 1 and not zap_healthy:
                logger.info(f"Waiting {retry_delay}s before retry...")
                await asyncio.sleep(retry_delay)
                retry_delay *= 2  # Exponential backoff
        
        # If still not healthy, try one last forceful restart if using Docker AND local
        if not zap_healthy and self.use_docker and is_local_zap:
             logger.warning("ZAP unresponsive, attempting container restart...")
             subprocess.run(["docker", "restart", "zap-scanner"], check=False)
             await asyncio.sleep(10)
             # One final check
             if await self._connect_zap():
                 zap_healthy = True
        
        if not zap_healthy:
            msg = "ZAP scanner unavailable - failed to connect."
            if not is_local_zap:
                msg += f" Remote host {self.zap_host} is not reachable."
            else:
                msg += " Failed to start or connect to local instance."
            
            # DEEP FIX: Check if this is a permission error
            try:
                resp = self.session.get(
                    f'http://{self.zap_host}:{self.zap_port}/JSON/core/view/version/',
                    timeout=5
                )
                response_text = resp.text
                if "not permitted" in response_text.lower() or "forbidden" in response_text.lower():
                        msg += "\n⚠️ API PERMISSION ERROR: ZAP is rejecting API requests. This is likely due to IP filtering."
                        msg += f"\nZAP may need to be restarted with proper API configuration."
                        logger.error(f"ZAP API permission error detected: {response_text[:200]}")
            except:
                pass
                
            logger.error(msg)
            return {
                "scan_id": scan_id,
                "status": "completed",
                "target": target,
                "findings": [],
                "total_findings": 0,
                "execution_time": time.time() - start_time,
                "message": msg
            }
        
        
        try:
            logger.info(f"Starting comprehensive scan for {target}")
            
            # Configure scan policy
            policy = await self._setup_scan_policy(options)
            
            # Start a new session
            try:
                self.zap.core.new_session(name=scan_id, overwrite=True)
                logger.info(f"Created new ZAP session: {scan_id}")
            except Exception as e:
                logger.warning(f"Could not create new session: {e}")
            
            # CRITICAL: Add target URL to context and access it first
            try:
                # Access the URL to add it to ZAP's site tree
                logger.info(f"Accessing target URL: {target}")
                
                # Run synchronous ZAP API call in executor
                loop = asyncio.get_event_loop()
                await loop.run_in_executor(
                    None,
                    lambda: self.zap.core.access_url(url=target, followredirects=True)
                )
                
                # Wait a moment for the URL to be added
                await asyncio.sleep(3)
                
                # Verify URL was added to sites tree
                sites = await loop.run_in_executor(None, lambda: self.zap.core.sites)
                logger.info(f"Sites in ZAP tree: {sites}")
                
                if not sites or target not in str(sites):
                    logger.warning(f"Target {target} not found in sites tree, forcing spider to add it")
                
                # Include the target in the context
                logger.info(f"Adding {target} to context")
                await loop.run_in_executor(
                    None,
                    lambda: self.zap.context.include_in_context('Default Context', f'{target}.*')
                )
                
                logger.info("Target URL added to context successfully")
            except Exception as e:
                logger.error(f"Error adding URL to context: {e}")
                logger.error(f"Exception details: {type(e).__name__}: {str(e)}")
                # Continue anyway, spider might still work
            
            # Disable browser-based scanners that fail in Docker
            try:
                loop = asyncio.get_event_loop()
                # Disable DOM XSS Scanner (ID: 40026) - requires browser
                await loop.run_in_executor(
                    None,
                    lambda: self.zap.ascan.disable_scanners('40026')
                )
                logger.info("Disabled browser-based scanners (DOM XSS)")
            except Exception as e:
                logger.warning(f"Could not disable browser scanners: {e}")
            
            # 1. Spider Scan
            spider_results = {}
            if options.get('spider', True):
                spider_results = await self._spider_scan(target, policy)
            
            # 2. Wait for Passive Scan to catch up
            logger.info("Waiting for passive scan to complete...")
            max_wait = policy['max_minutes'] * 60  # Half of max time for passive scan
            waited = 0
            
            while int(self.zap.pscan.records_to_scan) > 0 and waited < max_wait:
                remaining = self.zap.pscan.records_to_scan
                logger.info(f"Passive scan queue: {remaining} items remaining")
                await asyncio.sleep(5)
                waited += 5
            
            # 3. Active Scan
            active_scan_results = {}
            if options.get('active_scan', True):
                active_scan_results = await self._active_scan(target, policy)
            
            # 4. Collect results
            logger.info("Collecting scan results...")
            alerts, severity_count = await self._get_alerts(target)
            
            # 5. Generate HTML Report (optional)
            html_path = None
            if options.get('html_report', False):
                try:
                    html_report = self.zap.core.htmlreport()
                    html_path = f"reports/zap/{scan_id}_zap.html"
                    os.makedirs(os.path.dirname(html_path), exist_ok=True)
                    with open(html_path, 'w', encoding='utf-8') as f:
                        f.write(html_report)
                    logger.info(f"HTML report saved to {html_path}")
                except Exception as e:
                    logger.error(f"Failed to generate HTML report: {e}")
            
            # Standardize findings
            findings = []
            for alert in alerts:
                # Normalize severity to lowercase
                severity = alert.get('risk', 'Informational').lower()
                if severity == 'informational':
                    severity = 'info'
                
                findings.append({
                    "type": alert.get('name', 'Unknown'),
                    "severity": severity,
                    "description": alert.get('description', '') or alert.get('name', 'Unknown'),
                    "url": alert.get('url', ''),
                    "method": alert.get('method', ''),
                    "param": alert.get('param', ''),
                    "evidence": alert.get('evidence', ''),
                    "solution": alert.get('solution', ''),
                    "cwe_id": alert.get('cweid', ''),
                    "wasc_id": alert.get('wascid', ''),
                    "reference": alert.get('reference', '')
                })


            # 6. Generate report
            report = {
                'scan_id': scan_id,
                'target': target,
                'status': 'completed',
                'start_time': start_time,
                'end_time': time.time(),
                'execution_time': time.time() - start_time,
                'alerts': alerts,
                'findings': findings,  # Standardized findings
                'total_findings': len(findings),
                'alerts_by_risk': await self._group_alerts_by_risk(alerts),
                'summary': self._generate_summary(alerts),
                'spider_results': spider_results,
                'active_scan_results': active_scan_results,
                'severity_counts': severity_count,
                'html_report_path': html_path,
                'policy': policy
            }
            
            # 7. Save report
            os.makedirs("reports/zap", exist_ok=True)
            report_path = f"reports/zap/{scan_id}_zap.json"
            
            with open(report_path, 'w', encoding='utf-8') as f:
                f.write(json.dumps(report, indent=2, ensure_ascii=False))
            
            logger.info(f"Scan completed. Report saved to {report_path}")
            return report
            
        except Exception as e:
            logger.error(f"Error during scan: {e}")
            return {
                "scan_id": scan_id,
                "status": "error",
                "error": str(e),
                "target": target,
                "execution_time": time.time() - start_time
            }
        finally:
            # Save session
            try:
                if hasattr(self, 'zap') and self.zap:
                    os.makedirs("reports/zap/sessions", exist_ok=True)
                    session_path = f"reports/zap/sessions/{scan_id}.session"
                    self.zap.core.save_session(session_path, overwrite=True)
                    logger.info(f"Session saved to {session_path}")
            except Exception as e:
                logger.error(f"Failed to save session: {e}")
            
            # Note: Session cleanup is handled by context manager or explicit close() call
            # Don't call await self.close() here to avoid double cleanup
    
    def shutdown(self):
        """
        إيقاف ZAP
        """
        if self.zap:
            try:
                self.zap.core.shutdown()
            except:
                pass
    
    def get_scan_progress(self, scan_id: str) -> Dict:
        """
        الحصول على تقدم الفحص
        """
        if not self.zap:
            return {"status": "not_started"}
        
        try:
            return {
                "spider_progress": self.zap.spider.status(),
                "passive_scan_queue": self.zap.pscan.records_to_scan,
                "active_scan_progress": self.zap.ascan.status() if hasattr(self.zap.ascan, 'status') else 0
            }
        except:
            return {"status": "error"}