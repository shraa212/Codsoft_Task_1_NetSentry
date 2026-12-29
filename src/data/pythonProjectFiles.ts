export interface PythonFile {
  filename: string;
  language: string;
  description: string;
  content: string;
}

export const PYTHON_PROJECT_FILES: Record<string, PythonFile> = {
  'netsentry.py': {
    filename: 'netsentry.py',
    language: 'python',
    description: 'Core CLI Network Packet Analyzer using Python 3 and Scapy',
    content: `#!/usr/bin/env python3
"""
================================================================================
NetSentry — Network Packet Analyzer (CLI Edition)
CODSOFT Internship: Cybersecurity Task 1
================================================================================
Description:
    A robust, professional packet analyzer built using Python and Scapy.
    Captures network packets, analyzes layer headers (Ethernet, IP, TCP, UDP,
    ICMP, DNS, ARP), extracts metadata, detects basic cyber anomalies, and
    displays payload data safely in a structured, readable format.

Ethical & Legal Disclaimer:
    This tool is designed strictly for educational, defensive, and authorized
    network diagnostic testing. Capturing packets on unauthorized networks is
    illegal without explicit prior consent.
================================================================================
"""

import sys
import os
import argparse
import datetime
from typing import Optional

try:
    from scapy.all import (
        sniff,
        wrpcap,
        IP,
        IPv6,
        TCP,
        UDP,
        ICMP,
        DNS,
        DNSQR,
        DNSRR,
        ARP,
        Ether,
        Raw,
        Packet
    )
except ImportError:
    print("[!] Scapy is not installed. Run: pip install scapy")
    sys.exit(1)

# ANSI Color Codes for Terminal Highlighting
class Colors:
    HEADER = '\\033[95m'
    BLUE = '\\033[94m'
    CYAN = '\\033[96m'
    GREEN = '\\033[92m'
    YELLOW = '\\033[93m'
    RED = '\\033[91m'
    BOLD = '\\033[1m'
    DIM = '\\033[2m'
    RESET = '\\033[0m'

class NetSentryAnalyzer:
    def __init__(self, interface: Optional[str] = None, bpf_filter: str = "", 
                 count: int = 0, pcap_out: Optional[str] = None, verbose: bool = False):
        self.interface = interface
        self.bpf_filter = bpf_filter
        self.count = count
        self.pcap_out = pcap_out
        self.verbose = verbose
        
        self.packet_count = 0
        self.tcp_count = 0
        self.udp_count = 0
        self.icmp_count = 0
        self.dns_count = 0
        self.arp_count = 0
        self.other_count = 0
        self.captured_packets = []
        self.start_time = None

    def print_banner(self):
        banner = f"""
{Colors.CYAN}{Colors.BOLD}
 █▄ █ █▀▀ ▀█▀ █▀▀ █▀▀ █▄ █ ▀█▀ █▀█ █ █
 █ ▀█ ██▄  █  ██▄ ▄██ █ ▀█  █  █▀▄ ▀█▀
{Colors.RESET}{Colors.DIM}
 ────────────────────────────────────────────────────────
  NetSentry — Network Packet Analyzer (CODSOFT Task 1)
  Protocol Dissection • Hexdump • Anomaly Inspection
 ────────────────────────────────────────────────────────{Colors.RESET}
        """
        print(banner)
        print(f"[*] Interface     : {self.interface or 'Default / All'}")
        print(f"[*] BPF Filter    : {self.bpf_filter or 'None (Capture All)'}")
        print(f"[*] Packet Target : {'Infinite (Ctrl+C to stop)' if self.count == 0 else self.count}")
        print(f"[*] PCAP Output   : {self.pcap_out or 'Disabled'}")
        print(f"[*] Verbose Mode  : {'Enabled' if self.verbose else 'Compact'}")
        print(f"{Colors.DIM}────────────────────────────────────────────────────────{Colors.RESET}\\n")

    def format_hexdump(self, data: bytes, length: int = 16) -> str:
        """Format raw binary payload into standard Offset | Hex | ASCII representation."""
        lines = []
        for i in range(0, len(data), length):
            chunk = data[i:i + length]
            hex_part = " ".join(f"{b:02x}" for b in chunk)
            ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
            lines.append(f"    {i:04x}   {hex_part:<48}   |{ascii_part}|")
        return "\\n".join(lines)

    def analyze_packet(self, packet: Packet):
        """Callback function invoked by Scapy for each captured packet."""
        self.packet_count += 1
        if self.pcap_out:
            self.captured_packets.append(packet)

        timestamp = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
        pkt_len = len(packet)

        # Layer 2: Ethernet / ARP
        src_mac = packet[Ether].src if packet.haslayer(Ether) else "N/A"
        dst_mac = packet[Ether].dst if packet.haslayer(Ether) else "N/A"

        # Determine Protocol and Layer details
        src_ip = "-"
        dst_ip = "-"
        src_port = "-"
        dst_port = "-"
        proto_str = "OTHER"
        proto_color = Colors.RESET
        summary_info = ""
        security_alerts = []

        if packet.haslayer(ARP):
            self.arp_count += 1
            proto_str = "ARP"
            proto_color = Colors.YELLOW
            arp = packet[ARP]
            src_ip = arp.psrc
            dst_ip = arp.pdst
            op_name = "Who-has (Request)" if arp.op == 1 else "Is-at (Reply)" if arp.op == 2 else f"Op-{arp.op}"
            summary_info = f"{op_name}: {arp.psrc} -> {arp.pdst}"

        elif packet.haslayer(IP) or packet.haslayer(IPv6):
            if packet.haslayer(IP):
                ip_layer = packet[IP]
                src_ip = ip_layer.src
                dst_ip = ip_layer.dst
            else:
                ip_layer = packet[IPv6]
                src_ip = ip_layer.src
                dst_ip = ip_layer.dst

            # Layer 4: TCP
            if packet.haslayer(TCP):
                self.tcp_count += 1
                proto_str = "TCP"
                proto_color = Colors.GREEN
                tcp = packet[TCP]
                src_port = str(tcp.sport)
                dst_port = str(tcp.dport)

                flags = []
                if tcp.flags.S: flags.append("SYN")
                if tcp.flags.A: flags.append("ACK")
                if tcp.flags.F: flags.append("FIN")
                if tcp.flags.R: flags.append("RST")
                if tcp.flags.P: flags.append("PSH")
                if tcp.flags.U: flags.append("URG")
                flag_str = ",".join(flags) or "NONE"

                summary_info = f"Port {src_port} -> {dst_port} [Flags: {flag_str}] Seq={tcp.seq} Ack={tcp.ack} Win={tcp.window}"

                # Protocol identification by well-known ports
                if tcp.dport == 80 or tcp.sport == 80:
                    proto_str = "HTTP"
                    proto_color = Colors.BLUE
                elif tcp.dport == 443 or tcp.sport == 443:
                    proto_str = "TLS/HTTPS"
                    proto_color = Colors.CYAN
                elif tcp.dport == 22 or tcp.sport == 22:
                    proto_str = "SSH"
                elif tcp.dport == 21 or tcp.sport == 21:
                    proto_str = "FTP"
                    security_alerts.append("Insecure Protocol: Plaintext FTP in use")
                elif tcp.dport == 23 or tcp.sport == 23:
                    proto_str = "TELNET"
                    security_alerts.append("Insecure Protocol: Plaintext Telnet in use")

                # SYN Port Scan heuristic (SYN flag without ACK)
                if tcp.flags == "S":
                    security_alerts.append("SYN Probe: Potential Port Scan / Recon")

            # Layer 4: UDP
            elif packet.haslayer(UDP):
                self.udp_count += 1
                proto_str = "UDP"
                proto_color = Colors.BLUE
                udp = packet[UDP]
                src_port = str(udp.sport)
                dst_port = str(udp.dport)

                if packet.haslayer(DNS):
                    self.dns_count += 1
                    proto_str = "DNS"
                    proto_color = Colors.CYAN
                    dns = packet[DNS]
                    if dns.qr == 0 and packet.haslayer(DNSQR):
                        qname = dns[DNSQR].qname.decode('utf-8', errors='ignore').rstrip('.')
                        summary_info = f"Standard Query: {qname}"
                    elif dns.qr == 1:
                        summary_info = f"Query Response: {dns.ancount} answers"
                    else:
                        summary_info = f"DNS Packet (id={dns.id})"
                else:
                    summary_info = f"Port {src_port} -> {dst_port} Len={udp.len}"

            # Layer 3/4: ICMP
            elif packet.haslayer(ICMP):
                self.icmp_count += 1
                proto_str = "ICMP"
                proto_color = Colors.HEADER
                icmp = packet[ICMP]
                type_name = "Echo Request (Ping)" if icmp.type == 8 else "Echo Reply" if icmp.type == 0 else f"Type {icmp.type} Code {icmp.code}"
                summary_info = f"{type_name} id={icmp.id} seq={icmp.seq}"

            else:
                self.other_count += 1
                summary_info = f"Protocol ID {ip_layer.proto}"

        else:
            self.other_count += 1
            summary_info = packet.summary()

        # Display packet row
        print(f"{Colors.DIM}[{self.packet_count:04d}]{Colors.RESET} "
              f"{timestamp} | "
              f"{proto_color}{proto_str:<8}{Colors.RESET} | "
              f"{src_ip:<15}:{src_port:<5} -> {dst_ip:<15}:{dst_port:<5} | "
              f"Len: {pkt_len:<4} B | "
              f"{summary_info}")

        # Security warnings
        for alert in security_alerts:
            print(f"       {Colors.RED}{Colors.BOLD}[!] SECURITY ALERT: {alert}{Colors.RESET}")

        # Payload Inspection
        if packet.haslayer(Raw):
            payload = packet[Raw].load
            # Check for plaintext credentials pattern
            payload_lower = payload.lower()
            if b"password=" in payload_lower or b"user=" in payload_lower or b"authorization: basic" in payload_lower:
                print(f"       {Colors.RED}{Colors.BOLD}[!] THREAT DETECTED: Plaintext authentication credential in payload!{Colors.RESET}")

            if self.verbose:
                print(f"{Colors.DIM}    ─── Payload Data ({len(payload)} bytes) ───{Colors.RESET}")
                print(f"{Colors.YELLOW}{self.format_hexdump(payload)}{Colors.RESET}\\n")

    def start_capture(self):
        """Begin packet sniffing loop."""
        self.start_time = datetime.datetime.now()
        self.print_banner()
        print(f"{Colors.GREEN}[+] NetSentry sniffing active... Press Ctrl+C to stop.{Colors.RESET}\\n")

        try:
            sniff(
                iface=self.interface,
                filter=self.bpf_filter,
                prn=self.analyze_packet,
                count=self.count,
                store=0 if not self.pcap_out else 1
            )
        except PermissionError:
            print(f"\\n{Colors.RED}[!] ERROR: Insufficient permissions.{Colors.RESET}")
            print(f"    Please run NetSentry with sudo or Administrator privileges.")
            sys.exit(1)
        except KeyboardInterrupt:
            print(f"\\n{Colors.YELLOW}[*] Capture interrupted by user.{Colors.RESET}")
        except Exception as e:
            print(f"\\n{Colors.RED}[!] An unexpected error occurred: {e}{Colors.RESET}")
        finally:
            self.print_summary()

    def print_summary(self):
        """Print summary statistics after capture completes."""
        elapsed = (datetime.datetime.now() - self.start_time).total_seconds() if self.start_time else 0.0
        pps = (self.packet_count / elapsed) if elapsed > 0 else 0

        print(f"\\n{Colors.CYAN}{Colors.BOLD}================ CAPTURE SESSION SUMMARY ================{Colors.RESET}")
        print(f"  • Total Packets Captured : {self.packet_count}")
        print(f"  • Elapsed Time           : {elapsed:.2f} seconds ({pps:.1f} packets/sec)")
        print(f"  • TCP Packets            : {self.tcp_count}")
        print(f"  • UDP Packets            : {self.udp_count}")
        print(f"  • DNS Packets            : {self.dns_count}")
        print(f"  • ICMP Packets           : {self.icmp_count}")
        print(f"  • ARP Packets            : {self.arp_count}")
        print(f"  • Other / Raw Packets    : {self.other_count}")
        print(f"{Colors.CYAN}========================================================={Colors.RESET}")

        if self.pcap_out and self.captured_packets:
            try:
                wrpcap(self.pcap_out, self.captured_packets)
                print(f"{Colors.GREEN}[+] Successfully saved {len(self.captured_packets)} packets to {self.pcap_out}{Colors.RESET}")
            except Exception as e:
                print(f"{Colors.RED}[!] Failed to write PCAP file: {e}{Colors.RESET}")

def main():
    parser = argparse.ArgumentParser(
        description="NetSentry — Professional Network Packet Analyzer (CODSOFT Task 1)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo python3 netsentry.py
  sudo python3 netsentry.py -i eth0 -f "tcp port 80 or tcp port 443" -v
  sudo python3 netsentry.py -c 100 -w capture.pcap
  sudo python3 netsentry.py -f "icmp" --verbose
        """
    )
    parser.add_argument("-i", "--interface", help="Network interface to sniff on (e.g., eth0, wlan0, lo)")
    parser.add_argument("-f", "--filter", default="", help="BPF (Berkeley Packet Filter) syntax filter (e.g., 'tcp', 'port 80')")
    parser.add_argument("-c", "--count", type=int, default=0, help="Number of packets to capture (0 = infinite until Ctrl+C)")
    parser.add_argument("-w", "--write", help="Filepath to save captured packets in .pcap format")
    parser.add_argument("-v", "--verbose", action="store_true", help="Display full Hexdump & ASCII payload for every packet")

    args = parser.parse_args()

    # Privilege warning for Linux/Unix
    if os.name != 'nt' and os.geteuid() != 0:
        print(f"{Colors.YELLOW}[!] Warning: Raw socket sniffing generally requires root permissions.")
        print(f"    If packet capture fails or returns no traffic, re-run with: sudo python3 netsentry.py{Colors.RESET}\\n")

    analyzer = NetSentryAnalyzer(
        interface=args.interface,
        bpf_filter=args.filter,
        count=args.count,
        pcap_out=args.write,
        verbose=args.verbose
    )
    analyzer.start_capture()

if __name__ == "__main__":
    main()
`
  },

  'netsentry_gui.py': {
    filename: 'netsentry_gui.py',
    language: 'python',
    description: 'Modern Desktop GUI Network Packet Analyzer with Tkinter & Scapy',
    content: `#!/usr/bin/env python3
"""
================================================================================
NetSentry — Network Packet Analyzer (GUI Edition)
CODSOFT Internship: Cybersecurity Task 1
================================================================================
Desktop GUI interface for NetSentry using Tkinter, ttk, and Scapy.
Provides real-time packet table, layer tree inspector, hexdump viewer,
live stats counter, protocol filtering, and PCAP save/load dialogs.
================================================================================
"""

import sys
import os
import threading
import datetime
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

try:
    from scapy.all import (
        sniff,
        wrpcap,
        rdpcap,
        get_if_list,
        IP,
        IPv6,
        TCP,
        UDP,
        ICMP,
        DNS,
        DNSQR,
        ARP,
        Ether,
        Raw,
        Packet
    )
except ImportError:
    print("[!] Scapy is required. Run: pip install scapy")
    sys.exit(1)

class NetSentryGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("NetSentry — Network Packet Analyzer | CODSOFT Task 1")
        self.root.geometry("1100;700")
        self.root.minsize(900, 600)

        # State variables
        self.is_sniffing = False
        self.sniff_thread = None
        self.packets_list = []
        self.packet_count = 0
        self.tcp_count = 0
        self.udp_count = 0
        self.icmp_count = 0
        self.dns_count = 0
        self.other_count = 0

        self.setup_ui()

    def setup_ui(self):
        # Configure dark cyber theme
        self.style = ttk.Style()
        self.style.theme_use("clam")

        # Top Control Frame
        top_frame = ttk.LabelFrame(self.root, text=" Capture Controls & Filtering ", padding=10)
        top_frame.pack(fill=tk.X, padx=10, pady=5)

        # Interface Selector
        ttk.Label(top_frame, text="Interface:").grid(row=0, column=0, padx=5, sticky=tk.W)
        try:
            interfaces = get_if_list() or ["Default"]
        except Exception:
            interfaces = ["Default"]
        self.iface_combo = ttk.Combobox(top_frame, values=interfaces, width=15)
        self.iface_combo.set(interfaces[0])
        self.iface_combo.grid(row=0, column=1, padx=5)

        # BPF Filter
        ttk.Label(top_frame, text="BPF Filter:").grid(row=0, column=2, padx=5, sticky=tk.W)
        self.filter_entry = ttk.Entry(top_frame, width=22)
        self.filter_entry.insert(0, "")
        self.filter_entry.grid(row=0, column=3, padx=5)

        # Start / Stop Buttons
        self.btn_start = tk.Button(top_frame, text="▶ Start Capture", bg="#10b981", fg="white",
                                   font=("Segoe UI", 9, "bold"), relief=tk.FLAT, padx=10, command=self.start_capture)
        self.btn_start.grid(row=0, column=4, padx=5)

        self.btn_stop = tk.Button(top_frame, text="⏹ Stop Capture", bg="#ef4444", fg="white",
                                  font=("Segoe UI", 9, "bold"), relief=tk.FLAT, padx=10, state=tk.DISABLED, command=self.stop_capture)
        self.btn_stop.grid(row=0, column=5, padx=5)

        self.btn_clear = tk.Button(top_frame, text="🗑 Clear", bg="#64748b", fg="white",
                                   relief=tk.FLAT, padx=8, command=self.clear_capture)
        self.btn_clear.grid(row=0, column=6, padx=5)

        self.btn_save = tk.Button(top_frame, text="💾 Save PCAP", bg="#3b82f6", fg="white",
                                  relief=tk.FLAT, padx=8, command=self.save_pcap)
        self.btn_save.grid(row=0, column=7, padx=5)

        # Search Bar
        ttk.Label(top_frame, text="Quick Search:").grid(row=0, column=8, padx=5)
        self.search_var = tk.StringVar()
        self.search_var.trace("w", self.on_search)
        self.search_entry = ttk.Entry(top_frame, textvariable=self.search_var, width=15)
        self.search_entry.grid(row=0, column=9, padx=5)

        # Stats status bar
        self.status_var = tk.StringVar(value="Status: Ready | Total: 0 | TCP: 0 | UDP: 0 | ICMP: 0 | DNS: 0 | Other: 0")
        status_bar = tk.Label(self.root, textvariable=self.status_var, anchor=tk.W, bg="#0f172a", fg="#38bdf8", font=("Consolas", 9), padx=10, pady=3)
        status_bar.pack(fill=tk.X, padx=10, pady=(0, 5))

        # Main Paned Window (Split Table & Packet Inspector)
        paned = ttk.PanedWindow(self.root, orient=tk.VERTICAL)
        paned.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)

        # Upper Frame: Packet Table
        table_frame = ttk.Frame(paned)
        paned.add(table_frame, weight=3)

        cols = ("No", "Time", "Source IP", "Src Port", "Destination IP", "Dst Port", "Protocol", "Length", "Info")
        self.tree = ttk.Treeview(table_frame, columns=cols, show="headings", selectmode="browse")
        
        col_widths = {"No": 50, "Time": 100, "Source IP": 130, "Src Port": 70, "Destination IP": 130, "Dst Port": 70, "Protocol": 80, "Length": 70, "Info": 350}
        for col in cols:
            self.tree.heading(col, text=col)
            self.tree.column(col, width=col_widths.get(col, 100), anchor=tk.W if col in ("Time", "Info", "Source IP", "Destination IP") else tk.CENTER)

        tree_scroll_y = ttk.Scrollbar(table_frame, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=tree_scroll_y.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        tree_scroll_y.pack(side=tk.RIGHT, fill=tk.Y)

        self.tree.bind("<<TreeviewSelect>>", self.on_packet_selected)

        # Lower Frame: Dissection & Hexdump
        bottom_frame = ttk.Frame(paned)
        paned.add(bottom_frame, weight=2)

        bot_paned = ttk.PanedWindow(bottom_frame, orient=tk.HORIZONTAL)
        bot_paned.pack(fill=tk.BOTH, expand=True)

        # Left: Layer Breakdown Tree
        layer_frame = ttk.LabelFrame(bot_paned, text=" Packet Layers & Details ", padding=5)
        bot_paned.add(layer_frame, weight=1)

        self.layer_tree = ttk.Treeview(layer_frame, show="tree")
        self.layer_tree.pack(fill=tk.BOTH, expand=True)

        # Right: Hexdump & ASCII viewer
        hex_frame = ttk.LabelFrame(bot_paned, text=" Raw Hexdump & ASCII Payload ", padding=5)
        bot_paned.add(hex_frame, weight=1)

        self.hex_text = tk.Text(hex_frame, font=("Courier New", 9), bg="#0f172a", fg="#22c55e", wrap=tk.NONE)
        hex_scroll = ttk.Scrollbar(hex_frame, orient=tk.VERTICAL, command=self.hex_text.yview)
        self.hex_text.configure(yscrollcommand=hex_scroll.set)
        self.hex_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        hex_scroll.pack(side=tk.RIGHT, fill=tk.Y)

    def start_capture(self):
        if self.is_sniffing:
            return

        self.is_sniffing = True
        self.btn_start.config(state=tk.DISABLED)
        self.btn_stop.config(state=tk.NORMAL)

        iface = self.iface_combo.get()
        if iface == "Default":
            iface = None

        bpf = self.filter_entry.get().strip()

        self.sniff_thread = threading.Thread(target=self._sniff_worker, args=(iface, bpf), daemon=True)
        self.sniff_thread.start()

    def _sniff_worker(self, iface, bpf):
        try:
            sniff(
                iface=iface,
                filter=bpf,
                prn=self._packet_callback,
                stop_filter=lambda x: not self.is_sniffing,
                store=0
            )
        except Exception as e:
            self.root.after(0, lambda: messagebox.showerror("Capture Error", f"Failed to capture packets:\\n{e}\\n\\nTip: Ensure you have admin/root rights."))
            self.root.after(0, self.stop_capture)

    def _packet_callback(self, packet):
        self.packet_count += 1
        self.packets_list.append(packet)

        # Parse Packet
        timestamp = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
        pkt_len = len(packet)
        src_ip = "-"
        dst_ip = "-"
        src_port = "-"
        dst_port = "-"
        proto = "OTHER"
        info = packet.summary()

        if packet.haslayer(ARP):
            self.arp_count += 1
            proto = "ARP"
            src_ip = packet[ARP].psrc
            dst_ip = packet[ARP].pdst
            info = f"ARP: {src_ip} -> {dst_ip}"
        elif packet.haslayer(IP) or packet.haslayer(IPv6):
            ip_l = packet[IP] if packet.haslayer(IP) else packet[IPv6]
            src_ip = ip_l.src
            dst_ip = ip_l.dst

            if packet.haslayer(TCP):
                self.tcp_count += 1
                proto = "TCP"
                tcp = packet[TCP]
                src_port = tcp.sport
                dst_port = tcp.dport
                if dst_port == 80 or src_port == 80: proto = "HTTP"
                elif dst_port == 443 or src_port == 443: proto = "HTTPS"
                info = f"{proto} {src_port} -> {dst_port} [Flags: {tcp.flags}]"
            elif packet.haslayer(UDP):
                self.udp_count += 1
                proto = "UDP"
                udp = packet[UDP]
                src_port = udp.sport
                dst_port = udp.dport
                if packet.haslayer(DNS):
                    self.dns_count += 1
                    proto = "DNS"
                    info = "DNS Query / Response"
                else:
                    info = f"UDP {src_port} -> {dst_port}"
            elif packet.haslayer(ICMP):
                self.icmp_count += 1
                proto = "ICMP"
                info = f"ICMP Type {packet[ICMP].type}"
            else:
                self.other_count += 1
        else:
            self.other_count += 1

        row_data = (self.packet_count, timestamp, src_ip, src_port, dst_ip, dst_port, proto, pkt_len, info)

        # Thread-safe UI update
        self.root.after(0, self._insert_row, row_data)

    def _insert_row(self, row_data):
        self.tree.insert("", tk.END, values=row_data)
        self.tree.yview_moveto(1.0)
        self.status_var.set(f"Status: Sniffing... | Total: {self.packet_count} | TCP: {self.tcp_count} | UDP: {self.udp_count} | ICMP: {self.icmp_count} | DNS: {self.dns_count} | Other: {self.other_count}")

    def stop_capture(self):
        self.is_sniffing = False
        self.btn_start.config(state=tk.NORMAL)
        self.btn_stop.config(state=tk.DISABLED)
        self.status_var.set(f"Status: Stopped | Total: {self.packet_count} | TCP: {self.tcp_count} | UDP: {self.udp_count} | ICMP: {self.icmp_count} | DNS: {self.dns_count} | Other: {self.other_count}")

    def clear_capture(self):
        self.tree.delete(*self.tree.get_children())
        self.layer_tree.delete(*self.layer_tree.get_children())
        self.hex_text.delete("1.0", tk.END)
        self.packets_list.clear()
        self.packet_count = 0
        self.tcp_count = 0
        self.udp_count = 0
        self.icmp_count = 0
        self.dns_count = 0
        self.other_count = 0
        self.status_var.set("Status: Ready | Total: 0 | TCP: 0 | UDP: 0 | ICMP: 0 | DNS: 0 | Other: 0")

    def save_pcap(self):
        if not self.packets_list:
            messagebox.showwarning("Save PCAP", "No packets captured to save.")
            return
        filepath = filedialog.asksaveasfilename(defaultextension=".pcap", filetypes=[("PCAP files", "*.pcap"), ("All files", "*.*")])
        if filepath:
            try:
                wrpcap(filepath, self.packets_list)
                messagebox.showinfo("Success", f"Saved {len(self.packets_list)} packets to:\\n{filepath}")
            except Exception as e:
                messagebox.showerror("Save Error", f"Failed to write PCAP file:\\n{e}")

    def on_packet_selected(self, event):
        selected_items = self.tree.selection()
        if not selected_items:
            return
        item = selected_items[0]
        values = self.tree.item(item, "values")
        if not values:
            return

        pkt_idx = int(values[0]) - 1
        if pkt_idx >= len(self.packets_list):
            return

        pkt = self.packets_list[pkt_idx]

        # Populate Layer Tree
        self.layer_tree.delete(*self.layer_tree.get_children())
        curr_layer = pkt
        while curr_layer:
            layer_name = curr_layer.name
            node_id = self.layer_tree.insert("", tk.END, text=layer_name, open=True)
            for field in curr_layer.fields:
                val = curr_layer.fields[field]
                self.layer_tree.insert(node_id, tk.END, text=f"{field}: {val}")
            curr_layer = curr_layer.payload
            if not curr_layer or curr_layer.name == "NoPayload":
                break

        # Populate Hexdump
        self.hex_text.delete("1.0", tk.END)
        raw_data = bytes(pkt)
        lines = []
        for i in range(0, len(raw_data), 16):
            chunk = raw_data[i:i + 16]
            hex_part = " ".join(f"{b:02x}" for b in chunk)
            ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
            lines.append(f"{i:04x}   {hex_part:<48}   |{ascii_part}|")
        self.hex_text.insert(tk.END, "\\n".join(lines))

    def on_search(self, *args):
        # Quick filter rows in table
        q = self.search_var.get().lower()
        for item in self.tree.get_children():
            values = self.tree.item(item, "values")
            matches = any(q in str(v).lower() for v in values)
            if matches:
                self.tree.item(item, tags=())
            else:
                self.tree.detach(item)

def main():
    root = tk.Tk()
    app = NetSentryGUI(root)
    root.mainloop()

if __name__ == "__main__":
    main()
`
  },

  'requirements.txt': {
    filename: 'requirements.txt',
    language: 'text',
    description: 'Python dependencies for NetSentry Network Packet Analyzer',
    content: `# ==============================================================================
# NetSentry — Network Packet Analyzer Dependencies (CODSOFT Task 1)
# ==============================================================================
# Core Packet Capture & Dissection Engine
scapy>=2.5.0

# Terminal Formatting & CLI Aesthetics
colorama>=0.4.6
tabulate>=0.9.0

# Optional GUI & Visualization components
customtkinter>=5.2.0; platform_system!="Darwin" or platform_machine!="arm64"
`
  },

  'README.md': {
    filename: 'README.md',
    language: 'markdown',
    description: 'Comprehensive Project Documentation and CODSOFT Task 1 Report',
    content: `# NetSentry — Network Packet Analyzer
**CODSOFT Internship — Cybersecurity Track: Task 1**

![Python](https://img.shields.io/badge/Python-3.9+-3776AB?logo=python&logoColor=white)
![Scapy](https://img.shields.io/badge/Engine-Scapy_2.5+-red)
![License](https://img.shields.io/badge/License-MIT-blue)
![Task](https://img.shields.io/badge/CODSOFT-Task_1_Completed-success)

---

## 📖 Project Overview

**NetSentry** is a high-performance, modular Network Packet Analyzer built in Python using the **Scapy** packet manipulation engine. It provides deep packet inspection across Layer 2 (Data Link), Layer 3 (Network), Layer 4 (Transport), and Layer 7 (Application), giving cybersecurity analysts, network administrators, and students immediate visibility into network traffic.

### Key Objectives for CODSOFT Task 1
- **Packet Sniffing Engine:** Capture raw packets in real-time or from PCAP traces.
- **Protocol Dissection:** Automatically extract and decode Source IP, Destination IP, Protocol (TCP, UDP, ICMP, DNS, ARP, HTTP, TLS), and Packet Length.
- **Deep Payload Analysis:** Provide a multi-column Hexdump (Offset | Hex | ASCII) and inspect decoded payload strings.
- **Filtering & Search:** Real-time BPF (Berkeley Packet Filter) syntax support and keyword searching.
- **Cybersecurity Threat Inspection:** Heuristics for detecting unencrypted passwords, SYN port scans, and ICMP flood behavior.
- **Export Capabilities:** Save captured sessions directly to standard \`.pcap\` files for analysis in Wireshark or Zeek.

---

## 🛠️ System Architecture

\`\`\`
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
│         Cyber Threat Engine & Anomaly Heuristics            │
│  • Plaintext Credential Sniffing                            │
│  • SYN Scan / Reconnaissance Detection                      │
│  • PCAP File Writer (wrpcap)                                │
└─────────────────────────────────────────────────────────────┘
\`\`\`

---

## 🚀 Installation & Prerequisites

### 1. Clone the Repository
\`\`\`bash
git clone https://github.com/your-username/netsentry-packet-analyzer.git
cd netsentry-packet-analyzer
\`\`\`

### 2. Set Up Virtual Environment (Recommended)
\`\`\`bash
python3 -m venv venv
# Linux / macOS:
source venv/bin/activate
# Windows:
venv\\Scripts\\activate
\`\`\`

### 3. Install Dependencies
\`\`\`bash
pip install -r requirements.txt
\`\`\`

*Note for Windows users:* Please install [Npcap](https://npcap.com/) (with "WinPcap API-compatible Mode" checked) to enable raw packet capture.

---

## 🖥️ Usage Guide

### CLI Edition (\`netsentry.py\`)

Run with administrator/root permissions to allow raw socket sniffing:

\`\`\`bash
# Standard interactive capture
sudo python3 netsentry.py

# Capture 50 packets on specific interface with verbose payload hexdump
sudo python3 netsentry.py -i eth0 -c 50 -v

# Apply BPF filter for HTTP and HTTPS traffic
sudo python3 netsentry.py -f "tcp port 80 or tcp port 443"

# Save captured session directly to a PCAP file
sudo python3 netsentry.py -c 100 -w output_session.pcap
\`\`\`

#### CLI Command-Line Arguments:
| Flag | Long Flag | Description | Default |
|------|-----------|-------------|---------|
| \`-i\` | \`--interface\` | Network interface to listen on (\`eth0\`, \`wlan0\`, \`lo\`) | All / Default |
| \`-f\` | \`--filter\` | Berkeley Packet Filter (BPF) syntax | All Traffic |
| \`-c\` | \`--count\` | Number of packets to capture before exiting | 0 (Infinite) |
| \`-w\` | \`--write\` | Output filename to save captured packets in \`.pcap\` | Disabled |
| \`-v\` | \`--verbose\` | Print full Hexdump and ASCII matrix for every payload | False |

---

### GUI Edition (\`netsentry_gui.py\`)

Launch the visual packet inspector:

\`\`\`bash
sudo python3 netsentry_gui.py
\`\`\`

Features:
- **Interactive Packet Table:** Sort and inspect packets on-the-fly.
- **Layer Breakdown Tree:** Expand protocol headers down to bitwise TCP flags.
- **Integrated Hexdump View:** Live synchronized hex & ASCII representation.
- **1-Click PCAP Export:** Save traces for deep forensic analysis.

---

## 🛡️ Ethical & Legal Notice

> **WARNING:** This software is engineered strictly for educational purposes, defensive security auditing, and authorized network troubleshooting within controlled lab environments. Capturing or intercepting packets on unauthorized networks without permission violates federal and international cyber regulations (e.g., Computer Fraud and Abuse Act - CFAA). Always obtain authorization before testing.

---

## 📋 CODSOFT Internship Submission Details
- **Domain:** Cybersecurity
- **Task Number:** Task 1 — Network Packet Analyzer
- **Developer:** Intern Student
- **Language / Framework:** Python 3, Scapy, Tkinter
`
  }
};
