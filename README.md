<div align="center">
  <img src="database/assets/banner.svg" alt="MAUL - Brother Program of Vader" width="100%"/>
</div>

---

### *By a Star Wars Nerd*

> **"Fear is my ally."** - Darth Maul

Infrastructure mapping and enumeration tool. Takes IPs/domains from **Vader** and maps infrastructure via PTR records, SSL certs, subdomain/directory bruteforcing.

**Core Features:** IP-to-Domain mapping • SSL cert extraction • Subdomain enumeration • Directory scanning • Multi-threaded

---

## Installation

```bash
git clone https://github.com/nsm-barii/maul.git
cd maul/src
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

---

## Usage

**Reverse DNS lookup:**
```bash
venv/bin/python src/main.py -i ips.txt --rdns --save
```

**Subdomain enumeration:**
```bash
venv/bin/python src/main.py -d domains.txt --subs --sub-wordlist 2 -t 100 --save
```

**Directory bruteforce:**
```bash
venv/bin/python src/main.py -d domains.txt --dirs --dir-wordlist 2 -t 50 --timeout 5 --save
```

**Full workflow:**
```bash
venv/bin/python src/main.py -i ips.txt --all -t 100 --sub-wordlist 2 --dir-wordlist 2 --save
```

---

## Key Arguments

### Input Options
| Flag | Description |
|------|-------------|
| `-i` | IP list file |
| `-u` | Single URL/domain |
| `-d` | Domain list file |
| `-t` | Max threads (default: 1000) |

### Scan Types
| Flag | Description |
|------|-------------|
| `--rdns` | Reverse DNS lookup on IPs |
| `--subs` | Subdomain enumeration |
| `--live` | Check which domains/subs are alive |
| `--dirs` | Directory/file bruteforce |
| `--all` | Run all scan types |

### Scan Configuration
| Flag | Description |
|------|-------------|
| `--status-codes` | HTTP status codes to filter (default: 200,204,301,302,303,304) |
| `--sub-wordlist` | `1`/`tiny.txt`, `2`/`small.txt`, `3`/`medium.txt`, `4`/`large.txt` (default: 2) |
| `--dir-wordlist` | `1`/`tiny.txt`, `2`/`small.txt`, `3`/`medium.txt`, `4`/`large.txt` (default: 2) |
| `--mutations` | Custom mutations wordlist for subdomain permutations |

### Output
| Flag | Description |
|------|-------------|
| `--timeout` | Request timeout in seconds (default: 5) |
| `--delay` | Seconds to sleep between requests per thread (default: 0) |
| `--save` | Save scan results to file |
| `--autosave` | Seconds between incremental autosaves while scanning (default: 30 with --all, 0 otherwise) |
| `--save-path` | Custom path inside database/saved_scans/ |
| `--x` | Custom output filename |

---

## Research

| Target | CVEs | Link |
|--------|------|------|
| Flashforge Web Infrastructure | 14 submitted (3 critical, 5 high, 6 medium) | [flashforge-web-infrastructure](https://github.com/NSM-Barii/flashforge-web-infrastructure) |

Mapped 3 root domains, 25 subdomains, 17 live hosts, and 115+ API endpoints across Flashforge/VoxelShare infrastructure.

Full research portfolio: [Security Research](https://github.com/stars/NSM-Barii/lists/security-research)

---

## v2 (Coming Soon)

v2 is in active development with significantly expanded recon capabilities — fingerprinting, JavaScript extraction, TLS analysis, probe modules, and port scanning. v2 was used alongside v1 during the Flashforge campaign and will be released soon.

---

## About

Created by **NSM-Barii** - Star Wars nerd | Cybersecurity enthusiast

**NSM Toolset:**
- **Vader** - Recon & discovery ([github.com/nsm-barii/vader](https://github.com/nsm-barii/vader))
- **Maul** - Infrastructure mapping

---

**Disclaimer:** Authorized testing only. Unauthorized scanning is illegal.

MIT License
