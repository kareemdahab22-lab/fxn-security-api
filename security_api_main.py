from fastapi import FastAPI, BackgroundTasks, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Dict, Optional, List, Union
from datetime import datetime
import time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import asyncio
import uvicorn
import os
import logging

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)

# Import shared state
from shared_state import scans_db

# Create thread pool for scanner operations
executor = ThreadPoolExecutor(max_workers=10)

# Create FastAPI app
app = FastAPI(
    title="Security Scanning Platform API",
    description="Comprehensive security scanning with multiple tools",
    version="2.0.0"
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Create necessary directories
Path("logs").mkdir(exist_ok=True)
Path("reports").mkdir(exist_ok=True)
Path("patches").mkdir(exist_ok=True)

# Advanced Models with Filtering Support
class ScanRequest(BaseModel):
    target: str
    scan_type: Optional[str] = None
    options: Optional[Dict] = {}
    
    # Advanced filtering options
    min_severity: Optional[str] = "info"  # Minimum severity: critical, high, medium, low, info
    exclude_patterns: Optional[List[str]] = []  # Patterns to exclude from results
    include_tags: Optional[List[str]] = []  # Only include findings with these tags
    exclude_tags: Optional[List[str]] = []  # Exclude findings with these tags
    deduplicate: Optional[bool] = True  # Remove duplicate findings
    max_findings: Optional[int] = None  # Maximum number of findings to return
    sort_by: Optional[str] = "severity"  # Sort by: severity, type, timestamp
    
    def get_merged_options(self) -> Dict:
        """Merge scan_type and filtering options into options dict"""
        merged = self.options.copy() if self.options else {}
        if self.scan_type:
            merged['scan_type'] = self.scan_type
        # Add filtering options
        merged['min_severity'] = self.min_severity
        merged['exclude_patterns'] = self.exclude_patterns
        merged['include_tags'] = self.include_tags
        merged['exclude_tags'] = self.exclude_tags
        merged['deduplicate'] = self.deduplicate
        merged['max_findings'] = self.max_findings
        merged['sort_by'] = self.sort_by
        return merged

class ParallelScanRequest(BaseModel):
    target: str
    scan_type: Optional[str] = "aggressive"  # Changed default to aggressive
    active_scanners: Optional[List[str]] = None
    min_severity: Optional[str] = "info"
    deduplicate: Optional[bool] = True

# Severity ranking for filtering and sorting
SEVERITY_RANKS = {
    'critical': 5, 'high': 4, 'medium': 3, 'low': 2, 'info': 1, 'unknown': 0
}

def filter_and_process_findings(findings: Union[List[Dict], Dict], options: Dict) -> List[Dict]:
    """Advanced filtering and processing of scan findings"""
    if isinstance(findings, dict):
        findings = findings.get('findings', [])
        
    if not findings:
        return []
    
    processed = findings.copy()
    
    # 1. Severity filtering
    min_severity = options.get('min_severity', 'info').lower()
    min_rank = SEVERITY_RANKS.get(min_severity, 0)
    processed = [f for f in processed if SEVERITY_RANKS.get(
        str(f.get('severity', 'info')).lower(), 0) >= min_rank]
    
    # 2. Pattern exclusion
    exclude_patterns = options.get('exclude_patterns', [])
    if exclude_patterns:
        import re
        for pattern in exclude_patterns:
            try:
                regex = re.compile(pattern, re.IGNORECASE)
                processed = [f for f in processed if not regex.search(
                    str(f.get('description', '')) + str(f.get('type', '')))]
            except re.error:
                pass
    
    # 3. Tag filtering
    include_tags = options.get('include_tags', [])
    if include_tags:
        processed = [f for f in processed if any(
            tag in str(f.get('tags', [])) for tag in include_tags)]
    
    exclude_tags = options.get('exclude_tags', [])
    if exclude_tags:
        processed = [f for f in processed if not any(
            tag in str(f.get('tags', [])) for tag in exclude_tags)]
    
    # 4. Deduplication
    if options.get('deduplicate', True):
        seen = set()
        deduplicated = []
        for f in processed:
            key = (str(f.get('type', '')), str(f.get('description', ''))[:100], 
                   str(f.get('severity', '')))
            if key not in seen:
                seen.add(key)
                deduplicated.append(f)
        processed = deduplicated
    
    # 5. Sorting
    sort_by = options.get('sort_by', 'severity')
    if sort_by == 'severity':
        processed.sort(key=lambda x: SEVERITY_RANKS.get(
            str(x.get('severity', 'info')).lower(), 0), reverse=True)
    elif sort_by == 'type':
        processed.sort(key=lambda x: str(x.get('type', '')))
    
    # 6. Limit results
    max_findings = options.get('max_findings')
    if max_findings and len(processed) > max_findings:
        processed = processed[:max_findings]
    
    return processed


# Lazy loading function for scanners - runs in thread pool
def get_scanner_class(scanner_name: str):
    """Lazy load scanner classes - called from thread pool"""
    try:
        if scanner_name.lower() == "zap":
            from zap_wrapper import ZAPScanner
            return ZAPScanner
        elif scanner_name.lower() == "nuclei":
            from nuclei_wrapper import NucleiScanner
            return NucleiScanner
        elif scanner_name.lower() == "nikto":
            from docker_wrappers import NiktoScanner
            return NiktoScanner
        # SQLMap, Dalfox, FFUF removed
        elif scanner_name.lower() == "nmap":
            from docker_wrappers import NmapScanner
            return NmapScanner
        elif scanner_name.lower() == "trivy":
            from docker_wrappers import TrivyScanner  # Use docker exec version (fast)
            return TrivyScanner
        # HTTPX removed
        # Postman scanner removed
        else:
            return None
    except Exception as e:
        import traceback
        error_msg = f"Failed to import {scanner_name} scanner: {e}\n{traceback.format_exc()}"
        print(error_msg)
        return None

# Synchronous wrapper for scanner execution
def run_scanner_sync(scanner_name: str, target: str, scan_id: str, options: Dict):
    """Run scanner synchronously in thread pool"""
    try:
        # Load scanner class
        scanner_class = get_scanner_class(scanner_name)
        if not scanner_class:
            if scan_id in scans_db:
                scans_db[scan_id]["status"] = "failed"
                scans_db[scan_id]["error"] = f"Scanner {scanner_name} not available"
            return
        
        # Create scanner instance
        scanner = scanner_class()
        
        # Run scan synchronously with proper event loop handling
        import asyncio
        try:
            # In thread pool, there should be no running loop
            # Create a new event loop for this thread
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                result = loop.run_until_complete(scanner.scan(target, scan_id, options))
            finally:
                loop.close()
                asyncio.set_event_loop(None)  # Clean up
        except Exception as e:
            print(f"Scanner {scanner_name} execution error: {e}")
            if scan_id in scans_db:
                scans_db[scan_id]["status"] = "failed"
                scans_db[scan_id]["error"] = str(e)
                scans_db[scan_id]["completed_at"] = datetime.now().isoformat()
            raise
        
        # Update scan status with results
        if scan_id in scans_db:
            scans_db[scan_id]["status"] = "completed"
            scans_db[scan_id]["result"] = result
            scans_db[scan_id]["completed_at"] = datetime.now().isoformat()
            print(f"✓ {scanner_name} scan {scan_id} completed with {result.get('total_findings', 0)} findings")
        
    except Exception as e:
        if scan_id in scans_db:
            scans_db[scan_id]["status"] = "failed"
            scans_db[scan_id]["error"] = str(e)
            scans_db[scan_id]["completed_at"] = datetime.now().isoformat()
        print(f"Scanner {scanner_name} failed: {e}")

# Background task for running scans
async def run_scan_background(scanner_name: str, target: str, scan_id: str, options: Dict):
    """Run scan in background using thread pool"""
    loop = asyncio.get_event_loop()
    await loop.run_in_executor(
        executor,
        run_scanner_sync,
        scanner_name,
        target,
        scan_id,
        options
    )

# Root endpoint
@app.get("/")
async def root():
    return {
        "message": "Security Scanning Platform API",
        "version": "2.0.0",
        "docs": "/docs",
        "health": "/health"
    }

# Health check
@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "timestamp": datetime.now().isoformat(),
        "port": os.getenv("API_PORT", "8000")
    }

# Generic scanner endpoint creator
def create_scanner_endpoint(scanner_name: str, scanner_display_name: str):
    async def scanner_endpoint(request: ScanRequest, background_tasks: BackgroundTasks):
        scan_id = f"{scanner_name}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        
        # Get merged options (includes scan_type if provided)
        merged_options = request.get_merged_options()
        
        # Initialize scan in database
        scans_db[scan_id] = {
            "scan_id": scan_id,
            "type": scanner_display_name,
            "target": request.target,
            "status": "running",
            "started_at": datetime.now().isoformat()
        }
        
        # Add background task
        background_tasks.add_task(
            run_scan_background,
            scanner_name,
            request.target,
            scan_id,
            merged_options  # Use merged options
        )
        
        return {
            "scan_id": scan_id,
            "status": "started",
            "message": f"{scanner_display_name} scan initiated",
            "target": request.target,
            "timestamp": datetime.now().isoformat()
        }
    return scanner_endpoint

# Register all scanner endpoints
app.post("/api/v1/scan/zap")(create_scanner_endpoint("zap", "ZAP"))
app.post("/api/v1/scan/nuclei")(create_scanner_endpoint("nuclei", "Nuclei"))
app.post("/api/v1/scan/nikto")(create_scanner_endpoint("nikto", "Nikto"))
app.post("/api/v1/scan/nmap")(create_scanner_endpoint("nmap", "Nmap"))
app.post("/api/v1/scan/trivy")(create_scanner_endpoint("trivy", "Trivy"))
# SQLMap, Dalfox, FFUF, HTTPX, Postman endpoints removed

# Scan management endpoints
@app.get("/api/v1/scans")
async def list_scans():
    return {"scans": scans_db, "total": len(scans_db)}

@app.get("/api/v1/scans/{scan_id}")
async def get_scan(scan_id: str):
    """Get scan details by ID"""
    if scan_id not in scans_db:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scans_db[scan_id]

@app.get("/api/v1/scans/{scan_id}/status")
async def get_scan_status(scan_id: str):
    if scan_id not in scans_db:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scans_db[scan_id]

@app.get("/api/v1/scans/{scan_id}/results")
async def get_scan_results(scan_id: str):
    if scan_id not in scans_db:
        raise HTTPException(status_code=404, detail="Scan not found")
    
    scan = scans_db[scan_id]
    if scan["status"] != "completed":
        raise HTTPException(status_code=400, detail=f"Scan is {scan['status']}, not completed")
    
    return scan.get("result", {})

# ============================================================================
# UNIFIED SCAN ENDPOINT - All Scanners + Combined PDF
# ============================================================================

@app.post("/api/v1/scan/unified")
async def run_unified_scan(request: ScanRequest, background_tasks: BackgroundTasks):
    """
    Run ALL scanners (Nuclei, ZAP, Nmap, Nikto, Trivy) on target and generate
    ONE combined PDF report with all findings.
    
    This replaces the parallel scan endpoint with a simpler, unified approach.
    """
    scan_id = f"unified_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    target = request.target
    
    # Initialize scan in database
    scans_db[scan_id] = {
        "scan_id": scan_id,
        "type": "Unified Scan (All Scanners)",
        "target": target,
        "status": "running",
        "started_at": datetime.now().isoformat(),
        "scanners": ["nuclei", "zap", "nmap", "nikto", "trivy"],
        "findings": [],
        "results": {}
    }
    
    # Run unified scan in background
    background_tasks.add_task(run_unified_scan_background, target, scan_id, request.get_merged_options())
    
    return {
        "scan_id": scan_id,
        "type": "unified",
        "target": target,
        "status": "started",
        "message": "Unified scan initiated - running all scanners",
        "scanners": ["Nuclei", "ZAP", "Nmap", "Nikto", "Trivy"]
    }

def run_unified_scan_background(target: str, scan_id: str, options: Dict):
    """Run all scanners SEQUENTIALLY to ensure stability and reliability"""
    logging.info(f"Starting unified sequential scan {scan_id} for {target}")
    
    # Initialize results
    results = {}
    all_findings = []
    
    # Define scanner sequence - Critical for stability
    # Order: Network -> Port -> Web -> Vuln -> Secret
    sequence = ["nmap", "nuclei", "zap", "nikto", "trivy"]
    
    try:
        total_start_time = datetime.now()
        
        for scanner_name in sequence:
            scanner_start_time = datetime.now()
            logging.info(f"Starting {scanner_name} scan...")
            
            try:
                # Update status
                if scan_id in scans_db:
                    scans_db[scan_id]["status"] = f"running_{scanner_name}"
                    scans_db[scan_id]["current_scanner"] = scanner_name
                
                # Execute scanner synchronously
                run_scanner_sync(scanner_name, target, f"{scan_id}_{scanner_name}", options)
                
                # Collect result
                # Let's trust run_scanner_sync but we need to capture its output.
                # The current run_scanner_sync updates scans_db[sub_scan_id].
                
                sub_scan_id = f"{scan_id}_{scanner_name}"
                if sub_scan_id in scans_db and scans_db[sub_scan_id].get("status") == "completed":
                    scan_result = scans_db[sub_scan_id].get("result", {})
                    results[scanner_name] = scan_result
                    
                    # Aggregate findings
                    if "findings" in scan_result:
                        current_findings = scan_result["findings"]
                        # Tag with scanner name
                        for f in current_findings:
                            f['scanner'] = scanner_name
                        all_findings.extend(current_findings)
                        
                    logging.info(f"✓ {scanner_name} completed with {len(scan_result.get('findings', []))} findings")
                else:
                    logging.warning(f"⚠ {scanner_name} did not complete successfully")
                    results[scanner_name] = {"status": "failed", "error": "Unknown verification error"}

            except Exception as e:
                logging.error(f"❌ {scanner_name} failed: {e}")
                results[scanner_name] = {"status": "failed", "error": str(e)}
                # Continue to next scanner! processing isolation
            
            # Brief pause to let system settle
            time.sleep(2)
            
        # Optimization: Deduplicate findings
        filtered_findings = filter_and_process_findings(all_findings, options)
        
        # Update final status
        scans_db[scan_id].update({
            "status": "completed",
            "completed_at": datetime.now().isoformat(),
            "findings": filtered_findings,
            "total_findings": len(filtered_findings),
            "results": results,
            "execution_time": (datetime.now() - total_start_time).total_seconds()
        })
        
        logging.info(f"Unified scan {scan_id} FINISHED with {len(filtered_findings)} total findings")
            
    except Exception as e:
        scans_db[scan_id].update({
            "status": "failed",
            "error": str(e),
            "completed_at": datetime.now().isoformat()
        })
        print(f"Unified scan failed: {e}")

# ============================================================================
# PDF REPORT GENERATION
# ============================================================================

@app.get("/api/v1/reports/{scan_id}/advanced-pdf")
async def generate_advanced_pdf_report(scan_id: str):
    """
    Generate ULTIMATE AI-powered PDF report with:
    - CVSS v3.1 scoring for all findings
    - Visual diagrams (pie charts, bar charts, risk matrices)
    - AI-powered remediation with code patches
    - Professional formatting and organization
    - Support for all severity levels (critical to info)
    
    Works with ALL scanner types (Nmap, Nuclei, ZAP, Nikto, Trivy, Unified)
    """
    try:
        from advanced_pdf_generator import AdvancedPDFGenerator
        from fastapi.responses import FileResponse
        
        # Get scan from database
        if scan_id not in scans_db:
            raise HTTPException(status_code=404, detail="Scan not found")
        
        scan_data = scans_db[scan_id]
        
        # Extract findings - handle different scanner result formats
        findings = []
        
        # Check if this is a unified scan (findings at root level)
        if 'findings' in scan_data and scan_data['findings']:
            findings = scan_data['findings']
        # Check if this is an individual scanner scan (findings in result)
        elif 'result' in scan_data:
            result = scan_data['result']
            if isinstance(result, dict):
                # Try to get findings from result
                if 'findings' in result:
                    findings = result['findings']
                # For Nmap, also check vulnerabilities
                elif 'vulnerabilities' in result:
                    findings = result['vulnerabilities']
        
        # Prepare comprehensive scan data
        report_data = {
            'scan_id': scan_id,
            'target': scan_data.get('target', 'Unknown'),
            'findings': findings,
            'scan_results': scan_data.get('results', {}),
            'timestamp': scan_data.get('started_at', datetime.now().isoformat())
        }
        
        # Generate advanced PDF
        pdf_path = f"reports/{scan_id}_advanced_report.pdf"
        generator = AdvancedPDFGenerator()
        generator.generate(report_data, pdf_path)
        
        # Return PDF file
        return FileResponse(
            pdf_path,
            media_type='application/pdf',
            filename=f"{scan_id}_advanced_security_report.pdf"
        )
        
    except ImportError as e:
        raise HTTPException(
            status_code=503,
            detail=f"Advanced PDF generator not available: {str(e)}"
        )
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Error generating advanced PDF report: {str(e)}"
        )

@app.get("/api/v1/scans/{scan_id}/outputs")
async def get_scan_outputs(scan_id: str):
    """Get complete scanner outputs including stdout, stderr, and JSON"""
    if scan_id not in scans_db:
        raise HTTPException(status_code=404, detail="Scan not found")
    
    scan = scans_db[scan_id]
    result = scan.get("result", {})
    
    # Extract all available outputs
    outputs = {
        "scan_id": scan_id,
        "status": scan.get("status"),
        "scanner_type": scan.get("type"),
        "target": scan.get("target"),
        "outputs": {}
    }
    
    # Add structured outputs
    if "findings" in result:
        outputs["outputs"]["findings"] = result["findings"]
    
    if "summary" in result:
        outputs["outputs"]["summary"] = result["summary"]
    
    if "scanners_run" in result:
        outputs["outputs"]["scanners_run"] = result["scanners_run"]
    
    # Add raw outputs if available
    if "raw_output" in result:
        outputs["outputs"]["raw_output"] = result["raw_output"]
    
    if "stderr" in result:
        outputs["outputs"]["stderr"] = result["stderr"]
    
    if "stdout" in result:
        outputs["outputs"]["stdout"] = result["stdout"]
    
    return outputs


if __name__ == "__main__":
    print("Security Scanning Platform API")
    print("=" * 50)
    print(f"Starting server on http://0.0.0.0:8000")
    print(f"API Documentation: http://127.0.0.1:8000/docs")
    print("=" * 50)
    
    uvicorn.run(app, host="0.0.0.0", port=8000)
