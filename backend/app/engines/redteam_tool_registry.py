"""backend/app/engines/redteam_tool_registry.py
Stage 21 Autonomous Red Team Tool Registry.
Discovers installed security tools and registers native Python safe fallback modules.
Never automatically downloads, installs, or executes unverified binaries.
"""

import os
import platform
import shutil
import subprocess
from typing import Dict, Any, List, Optional

from .nmap_engine import find_nmap_executable, get_nmap_version


TOOL_CATALOG_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "name": "subfinder",
        "binary_names": ["subfinder", "subfinder.exe"],
        "supported_os": ["windows", "linux", "darwin"],
        "capabilities": ["passive_recon", "subdomain_discovery"],
        "required_permissions": "PASSIVE_READ",
        "input_formats": ["domain"],
        "output_formats": ["json", "text"],
        "safe_flags": ["-silent", "-json", "-timeout", "15"],
        "description": "Passive subdomain discovery using public sources.",
        "fallback_module": "native_dns_recon",
    },
    {
        "name": "amass",
        "binary_names": ["amass", "amass.exe"],
        "supported_os": ["windows", "linux", "darwin"],
        "capabilities": ["passive_recon", "asset_discovery"],
        "required_permissions": "PASSIVE_READ",
        "input_formats": ["domain"],
        "output_formats": ["json", "text"],
        "safe_flags": ["enum", "-passive", "-timeout", "2"],
        "description": "Authorized passive asset & ASN/subdomain discovery.",
        "fallback_module": "native_dns_recon",
    },
    {
        "name": "dnsrecon",
        "binary_names": ["dnsrecon", "dnsrecon.py"],
        "supported_os": ["windows", "linux", "darwin"],
        "capabilities": ["passive_recon", "dns_assessment"],
        "required_permissions": "PASSIVE_READ",
        "input_formats": ["domain"],
        "output_formats": ["json", "xml"],
        "safe_flags": ["-t", "std"],
        "description": "DNS record & SPF/DMARC configuration assessment.",
        "fallback_module": "native_dns_recon",
    },
    {
        "name": "httpx",
        "binary_names": ["httpx", "httpx.exe"],
        "supported_os": ["windows", "linux", "darwin"],
        "capabilities": ["service_discovery", "http_probe", "tech_fingerprint"],
        "required_permissions": "ACTIVE_SCAN_APPROVAL",
        "input_formats": ["url", "host"],
        "output_formats": ["json"],
        "safe_flags": ["-silent", "-json", "-status-code", "-title", "-tech-detect", "-timeout", "8"],
        "description": "Controlled HTTP/HTTPS service and header discovery.",
        "fallback_module": "native_http_probe",
    },
    {
        "name": "nmap",
        "binary_names": ["nmap", "nmap.exe"],
        "supported_os": ["windows", "linux", "darwin"],
        "capabilities": ["service_discovery", "port_scan", "service_version"],
        "required_permissions": "ACTIVE_SCAN_APPROVAL",
        "input_formats": ["ip", "cidr", "host"],
        "output_formats": ["xml", "json"],
        "safe_flags": ["-sV", "--version-light", "-F", "-T3", "--max-retries", "1", "--host-timeout", "20s"],
        "description": "Authorized port and service version discovery.",
        "fallback_module": "native_port_probe",
    },
    {
        "name": "nuclei",
        "binary_names": ["nuclei", "nuclei.exe"],
        "supported_os": ["windows", "linux", "darwin"],
        "capabilities": ["vulnerability_assessment", "misconfig_check"],
        "required_permissions": "ACTIVE_SCAN_APPROVAL",
        "input_formats": ["url", "host"],
        "output_formats": ["jsonl", "json"],
        "safe_flags": ["-silent", "-jsonl", "-etags", "dos,fuzz,intrusive,brute", "-rl", "5", "-timeout", "8"],
        "description": "Controlled non-destructive template vulnerability scanner.",
        "fallback_module": "native_header_audit",
    },
    {
        "name": "spiderfoot",
        "binary_names": ["spiderfoot", "sf.py"],
        "supported_os": ["windows", "linux", "darwin"],
        "capabilities": ["passive_recon", "osint"],
        "required_permissions": "PASSIVE_READ",
        "input_formats": ["domain", "ip"],
        "output_formats": ["json", "csv"],
        "safe_flags": ["-q"],
        "description": "Passive OSINT correlation across public metadata.",
        "fallback_module": "native_dns_recon",
    },
    {
        "name": "testssl.sh",
        "binary_names": ["testssl.sh", "testssl"],
        "supported_os": ["linux", "darwin"],
        "capabilities": ["service_discovery", "tls_audit"],
        "required_permissions": "ACTIVE_SCAN_APPROVAL",
        "input_formats": ["host:port"],
        "output_formats": ["json"],
        "safe_flags": ["--quiet", "--jsonfile-pretty"],
        "description": "TLS cipher, protocol, and certificate configuration audit.",
        "fallback_module": "native_tls_inspector",
    },
    {
        "name": "whatweb",
        "binary_names": ["whatweb"],
        "supported_os": ["linux", "darwin", "windows"],
        "capabilities": ["passive_recon", "tech_fingerprint"],
        "required_permissions": "PASSIVE_READ",
        "input_formats": ["url"],
        "output_formats": ["json"],
        "safe_flags": ["--aggression=1", "--log-json=-"],
        "description": "Non-intrusive web technology fingerprinting.",
        "fallback_module": "native_http_probe",
    },
]


def _find_binary(names: List[str]) -> Optional[str]:
    for bname in names:
        if bname.startswith("nmap"):
            nmap_path = find_nmap_executable()
            if nmap_path:
                return nmap_path
        found = shutil.which(bname)
        if found and os.path.exists(found):
            return found
        # Check common Windows Go/Tools directories (read-only discovery)
        for base in [
            os.path.join(os.path.expanduser("~"), "go", "bin"),
            r"C:\Program Files\ProjectDiscovery",
            r"C:\Tools",
        ]:
            candidate = os.path.join(base, bname)
            if os.path.exists(candidate):
                return candidate
    return None


def _probe_version(tool_name: str, exe_path: Optional[str]) -> str:
    if not exe_path:
        return "native-fallback-1.0"
    if tool_name == "nmap":
        return get_nmap_version(exe_path) or "installed"
    for flag in ("-version", "--version", "-V"):
        try:
            proc = subprocess.run(
                [exe_path, flag],
                capture_output=True,
                text=True,
                timeout=3.0,
                shell=False,
                check=False,
            )
            out = (proc.stdout or proc.stderr or "").strip()
            if out:
                return out.splitlines()[0][:120]
        except Exception:
            continue
    return "installed"


def get_tool_registry(include_fallbacks: bool = True) -> List[Dict[str, Any]]:
    """Returns live tool registry with installation status, OS support, and health."""
    current_os = platform.system().lower()
    registry: List[Dict[str, Any]] = []

    for spec in TOOL_CATALOG_DEFINITIONS:
        exe_path = _find_binary(spec["binary_names"])
        installed = exe_path is not None
        os_supported = current_os in spec["supported_os"]
        version = _probe_version(spec["name"], exe_path) if installed else "not-installed"

        if installed and os_supported:
            health = "HEALTHY"
        elif include_fallbacks:
            health = "FALLBACK_READY"
        else:
            health = "UNAVAILABLE"

        registry.append({
            "name": spec["name"],
            "version": version,
            "installed": installed,
            "executable_path": exe_path,
            "supported_os": spec["supported_os"],
            "os_compatible": os_supported,
            "capabilities": spec["capabilities"],
            "required_permissions": spec["required_permissions"],
            "input_formats": spec["input_formats"],
            "output_formats": spec["output_formats"],
            "safe_flags": spec["safe_flags"],
            "fallback_module": spec["fallback_module"],
            "health_status": health,
            "description": spec["description"],
        })

    return registry


def get_tool_entry(tool_name: str) -> Optional[Dict[str, Any]]:
    for entry in get_tool_registry():
        if entry["name"].lower() == tool_name.lower():
            return entry
    return None
