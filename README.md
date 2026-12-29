# NetSentry — Network Packet Analyzer
**CODSOFT Internship — Cybersecurity Track: Task 1**

![Python](https://img.shields.io/badge/Python-3.9+-3776AB?logo=python&logoColor=white)
![Scapy](https://img.shields.io/badge/Engine-Scapy_2.5+-red)
![Task](https://img.shields.io/badge/CODSOFT-Task_1_Completed-success)

---

## 📖 Project Overview

**NetSentry** is a high-performance, modular Network Packet Analyzer built in Python using the **Scapy** packet manipulation engine. It provides deep packet inspection across Layer 2 (Data Link), Layer 3 (Network), Layer 4 (Transport), and Layer 7 (Application), giving cybersecurity analysts, network administrators, and students immediate visibility into network traffic.

### Key Objectives for CODSOFT Task 1
- **Packet Sniffing Engine:** Capture raw packets in real-time.
- **Protocol Dissection:** Automatically extract and decode Source IP, Destination IP, Protocol (TCP, UDP, ICMP, DNS, ARP; HTTP and TLS are identified by port number), and Packet Length.
- **Deep Payload Analysis:** Provide a multi-column Hexdump (Offset | Hex | ASCII) and inspect decoded payload strings.
- **Filtering & Search:** Real-time BPF (Berkeley Packet Filter) syntax support and keyword searching.
- **Cybersecurity Threat Inspection:** The CLI flags plaintext credentials, FTP/Telnet use and possible SYN port scans.
- **Export Capabilities:** Save captured sessions directly to standard `.pcap` files for analysis in Wireshark or Zeek.

---

## 🛠️ System Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                      NetSentry Engine                       │
├──────────────────────────────┬──────────────────────────────┤
│  CLI (netsentry.py)          │  Desktop GUI (netsentry_gui) │
│  • ANSI Colorized Terminal   │  • Tkinter / ttk Treeview    │
│  • BPF Filtering & Arguments │  • Real-Time Packet Table    │
│  • Verbose Hexdump Output    │  • Multi-Layer Dissection    │
├──────────────────────────────┴──────────────────────────────┤
│                     Scapy Packet Engine                     │
│  [Ethernet] -> [IPv4/IPv6] -> [TCP/UDP/ICMP/ARP] -> [Raw]   │
├─────────────────────────────────────────────────────────────┤
│         Threat Heuristics (CLI only)                        │
│  • Plaintext Credential Sniffing                            │
│  • SYN Port Scan Alerts                                     │
│  • PCAP File Writer (wrpcap)                                │
└─────────────────────────────────────────────────────────────┘
```

---

## 🚀 Installation & Prerequisites

### 1. Clone the Repository
```bash
git clone https://github.com/your-username/netsentry-packet-analyzer.git
cd netsentry-packet-analyzer
```

### 2. Set Up Virtual Environment (Recommended)
```bash
python3 -m venv venv
# Linux / macOS:
source venv/bin/activate
# Windows:
venv\Scripts\activate
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

*Note for Linux users:* BPF filters need the libpcap library (`sudo apt install libpcap0.8` on Debian/Ubuntu). The GUI also needs Tkinter (`sudo apt install python3-tk`).

*Note for Windows users:* Please install [Npcap](https://npcap.com/) (with "WinPcap API-compatible Mode" checked) to enable raw packet capture.

---

## 🖥️ Usage Guide

### CLI Edition (`netsentry.py`)

Capturing needs root or administrator rights. On Linux / macOS, `sudo` does not use your activated virtual environment, so call its Python directly. On Windows, open the terminal as Administrator and use `python netsentry.py`.

```bash
# Standard interactive capture
sudo venv/bin/python netsentry.py

# Capture 50 packets on specific interface with verbose payload hexdump
sudo venv/bin/python netsentry.py -i eth0 -c 50 -v

# Apply BPF filter for HTTP and HTTPS traffic
sudo venv/bin/python netsentry.py -f "tcp port 80 or tcp port 443"

# Save captured session directly to a PCAP file
sudo venv/bin/python netsentry.py -c 100 -w output_session.pcap
```

#### CLI Command-Line Arguments:
| Flag | Long Flag | Description | Default |
|------|-----------|-------------|---------|
| `-i` | `--interface` | Network interface to listen on (`eth0`, `wlan0`, `lo`) | Default interface |
| `-f` | `--filter` | Berkeley Packet Filter (BPF) syntax | All Traffic |
| `-c` | `--count` | Number of packets to capture before exiting | 0 (Infinite) |
| `-w` | `--write` | Output filename to save captured packets in `.pcap` | Disabled |
| `-v` | `--verbose` | Print full Hexdump and ASCII matrix for every payload | False |

---

### GUI Edition (`netsentry_gui.py`)

Launch the visual packet inspector:

```bash
sudo venv/bin/python netsentry_gui.py
```

Features:
- **Interactive Packet Table:** View and inspect packets on-the-fly.
- **Layer Breakdown Tree:** View the header fields of each protocol layer, including TCP flags.
- **Integrated Hexdump View:** Live synchronized hex & ASCII representation.
- **1-Click PCAP Export:** Save traces for deep forensic analysis.

---

## 🛡️ Ethical & Legal Notice

> **WARNING:** This software is engineered strictly for educational purposes, defensive security auditing, and authorized network troubleshooting within controlled lab environments. Capturing or intercepting packets on unauthorized networks without permission violates federal and international cyber regulations (e.g., Computer Fraud and Abuse Act - CFAA). Always obtain authorization before testing.

---

## 📋 CODSOFT Internship Submission Details
- **Domain:** Cybersecurity
- **Task Number:** Task 1 — Network Packet Analyzer
- **Developer:** Shravani Vetal
- **Language / Framework:** Python 3, Scapy, Tkinter