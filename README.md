# Website Reconnaissance Toolkit

A Python-based recon tool that gathers domain intelligence and produces a
polished HTML + JSON report. Built for cybersecurity coursework, CTF prep,
or authorized penetration testing recon phases.

⚠️ **Legal notice:** Only run this against domains/hosts you own or have
explicit written authorization to test. Port scanning systems you don't
own may violate laws such as the CFAA (US) or the Computer Misuse Act (UK).

## Features
| Module | What it does |
|---|---|
| `domain_info.py` | WHOIS registration lookup (registrar, dates, name servers, contacts) |
| `dns_records.py` | Resolves A, AAAA, MX, NS, TXT, CNAME, SOA records |
| `subdomain_enum.py` | Passive enumeration via crt.sh certificate transparency logs + active DNS wordlist resolution |
| `port_scanner.py` | Nmap-based open port + service/version detection |
| `tech_detection.py` | Fingerprints CMS/frameworks/servers via HTTP headers and HTML markers |
| `report_generator.py` | Compiles everything into a dark-themed HTML report + raw JSON export |

## Project Structure
```
recon_toolkit/
├── main.py                  # CLI entry point
├── report_generator.py      # HTML/JSON report builder
├── requirements.txt
├── modules/
│   ├── domain_info.py
│   ├── dns_records.py
│   ├── subdomain_enum.py
│   ├── port_scanner.py
│   └── tech_detection.py
└── reports/                 # generated output lands here
```

## Setup Procedure

### 1. Prerequisites
- Python 3.9+
- Nmap installed on your system:
  - **Linux (Debian/Ubuntu):** `sudo apt install nmap`
  - **macOS:** `brew install nmap`
  - **Windows:** download installer from https://nmap.org/download.html

### 2. Install Python dependencies
```bash
cd recon_toolkit
pip install -r requirements.txt
```

### 3. Run a scan
```bash
python main.py example.com
```

Options:
```bash
python main.py example.com --no-portscan       # skip Nmap (faster, no admin/network risk)
python main.py example.com --no-subdomains      # skip subdomain enumeration
python main.py example.com --full-scan          # deeper Nmap scan with OS detection (slower)
python main.py example.com --output-dir myscans # custom report output folder
```

### 4. View the report
Open the generated file in a browser:
```
reports/example.com_report.html
```
A machine-readable copy is saved alongside it as `example.com_report.json`.

## How Each Step Works (Procedure Summary)

1. **Domain Information** — queries public WHOIS servers for registrar,
   creation/expiry dates, name servers, and registrant org/country.
2. **DNS Records** — uses `dnspython` to resolve standard record types
   directly against DNS resolvers (no scanning involved, fully passive).
3. **Subdomain Enumeration** — two passive/lightweight techniques:
   - Queries `crt.sh`, a public certificate transparency log search engine,
     for any subdomain that has ever had an SSL certificate issued for it.
   - Resolves ~25 common subdomain prefixes (www, mail, api, dev, etc.)
     directly via DNS.
4. **Port Scanning** — runs Nmap with `-sV` (service/version detection)
   against a curated list of commonly-exposed ports (21, 22, 80, 443, 3306,
   3389, etc.). `--full-scan` adds OS fingerprinting and a broader sweep.
5. **Technology Detection** — sends a single HTTP GET request and inspects
   response headers (`Server`, `X-Powered-By`, `CF-RAY`) and HTML body for
   signatures of common CMSs, JS frameworks, and CDNs.
6. **Report Export** — all results are merged into a single dict and
   rendered into a styled HTML report (for humans) and a JSON file (for
   feeding into other tools/pipelines).

## Extending the Toolkit
- Add new fingerprint signatures in `modules/tech_detection.py` → `SIGNATURES` dict.
- Add more subdomain guesses in `modules/subdomain_enum.py` → `COMMON_SUBDOMAINS`.
- Add a PDF export by rendering the HTML with a tool like `weasyprint`.
- Swap `report_generator.py`'s inline HTML for a Jinja2 template file for
  easier styling.

## Sample Output Sections
The generated report includes:
- Registrar & registration timeline
- Full DNS record table
- Subdomain badges (deduplicated)
- Open port / service / version table
- Detected technology badges + HTTP status
