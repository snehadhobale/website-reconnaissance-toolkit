"""
port_scanner.py
Performs an Nmap scan against a target host to discover open ports,
running services, and version/service-banner info.

Requires the `nmap` binary to be installed on the system
(sudo apt install nmap  /  brew install nmap).
"""

import nmap


COMMON_PORTS = "21,22,23,25,53,80,110,143,443,445,993,995,3306,3389,5432,8080,8443"


def scan_ports(target: str, ports: str = COMMON_PORTS, fast: bool = True) -> dict:
    """
    Scan `target` for open ports and service/version info.

    Args:
        target: IP address or hostname.
        ports: comma-separated port list or range (nmap syntax).
        fast: if True, uses -sV (service/version detection) on a
              restricted port list for speed. If False, adds -O
              (OS detection) and a full 1-1000 port sweep.

    Returns:
        dict with scan results, or an 'error' key on failure.
    """
    scanner = nmap.PortScanner()
    args = "-sV --version-light" if fast else "-sV -O"

    try:
        scanner.scan(hosts=target, ports=ports, arguments=args)
    except nmap.PortScannerError as e:
        return {"error": f"Nmap scan failed: {e}"}
    except Exception as e:
        return {"error": f"Unexpected error during scan: {e}"}

    result = {"target": target, "hosts": []}

    for host in scanner.all_hosts():
        host_info = {
            "ip": host,
            "hostname": scanner[host].hostname(),
            "state": scanner[host].state(),
            "ports": []
        }
        for proto in scanner[host].all_protocols():
            for port in sorted(scanner[host][proto].keys()):
                port_data = scanner[host][proto][port]
                host_info["ports"].append({
                    "port": port,
                    "protocol": proto,
                    "state": port_data.get("state"),
                    "service": port_data.get("name"),
                    "product": port_data.get("product"),
                    "version": port_data.get("version"),
                })
        result["hosts"].append(host_info)

    return result
