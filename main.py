#!/usr/bin/env python3
"""
Website Reconnaissance Toolkit
--------------------------------
Combines WHOIS, DNS, subdomain enumeration, Nmap port scanning,
and web technology fingerprinting into a single HTML/JSON report.

LEGAL NOTICE:
Only scan domains/hosts you own or have explicit written authorization
to test. Unauthorized port scanning may violate computer misuse laws
in your jurisdiction (e.g. CFAA in the US, Computer Misuse Act in the UK).

Usage:
    python main.py example.com
    python main.py example.com --no-portscan
    python main.py example.com --full-scan
"""

import argparse
import sys
import time

from modules.domain_info import get_domain_info
from modules.dns_records import get_dns_records
from modules.subdomain_enum import enumerate_subdomains
from modules.port_scanner import scan_ports
from modules.tech_detection import detect_technologies
from report_generator import generate_report


def banner():
    print(r"""
 __        __   _         ____                       
 \ \      / /__| |__     |  _ \ ___  ___ ___  _ __    
  \ \ /\ / / _ \ '_ \    | |_) / _ \/ __/ _ \| '_ \   
   \ V  V /  __/ |_) |   |  _ <  __/ (_| (_) | | | |  
    \_/\_/ \___|_.__/    |_| \_\___|\___\___/|_| |_|  

        Website Reconnaissance Toolkit
""")


def main():
    parser = argparse.ArgumentParser(description="Website Reconnaissance Toolkit")
    parser.add_argument("domain", help="Target domain, e.g. example.com")
    parser.add_argument("--no-portscan", action="store_true", help="Skip Nmap port scan")
    parser.add_argument("--no-subdomains", action="store_true", help="Skip subdomain enumeration")
    parser.add_argument("--full-scan", action="store_true", help="Deeper Nmap scan (OS detection, slower)")
    parser.add_argument("--output-dir", default="reports", help="Directory to save the report in")
    args = parser.parse_args()

    domain = args.domain.replace("http://", "").replace("https://", "").strip("/")

    banner()
    print(f"[*] Target: {domain}")
    print("[!] Ensure you have authorization to scan this target.\n")

    results = {}

    print("[1/5] Running WHOIS lookup...")
    results["domain_info"] = get_domain_info(domain)
    time.sleep(0.2)

    print("[2/5] Querying DNS records...")
    results["dns_records"] = get_dns_records(domain)
    time.sleep(0.2)

    if not args.no_subdomains:
        print("[3/5] Enumerating subdomains (crt.sh + wordlist)...")
        results["subdomains"] = enumerate_subdomains(domain)
    else:
        print("[3/5] Skipping subdomain enumeration.")
        results["subdomains"] = []

    if not args.no_portscan:
        print("[4/5] Scanning ports with Nmap (this may take a minute)...")
        results["port_scan"] = scan_ports(domain, fast=not args.full_scan)
    else:
        print("[4/5] Skipping port scan.")
        results["port_scan"] = {}

    print("[5/5] Detecting web technologies...")
    results["tech_detection"] = detect_technologies(domain)

    print("\n[*] Generating report...")
    html_path, json_path = generate_report(domain, results, output_dir=args.output_dir)

    print(f"\n✅ Report generated:")
    print(f"    HTML: {html_path}")
    print(f"    JSON: {json_path}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user.")
        sys.exit(1)
