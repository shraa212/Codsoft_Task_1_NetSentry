#!/usr/bin/env python3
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
import re
import time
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
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    BOLD = '\033[1m'
    DIM = '\033[2m'
    RESET = '\033[0m'

# Credential field names must be whole words, so "superuser=" is not reported
CREDENTIAL_RE = re.compile(rb"(?<![a-z0-9])(?:user|username|password|passwd|pass)=|authorization:\s*basic\s")

# Report a port scan when one source probes this many ports within the window
SCAN_PORTS = 10
SCAN_WINDOW = 10  # seconds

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
        self.syn_history = {}  # source IP -> {(destination IP, port): time seen}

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
        print(f"[*] Interface     : {self.interface or 'Default interface'}")
        print(f"[*] BPF Filter    : {self.bpf_filter or 'None (Capture All)'}")
        print(f"[*] Packet Target : {'Infinite (Ctrl+C to stop)' if self.count == 0 else self.count}")
        print(f"[*] PCAP Output   : {self.pcap_out or 'Disabled'}")
        print(f"[*] Verbose Mode  : {'Enabled' if self.verbose else 'Compact'}")
        print(f"{Colors.DIM}────────────────────────────────────────────────────────{Colors.RESET}\n")

    def format_hexdump(self, data: bytes, length: int = 16) -> str:
        """Format raw binary payload into standard Offset | Hex | ASCII representation."""
        lines = []
        for i in range(0, len(data), length):
            chunk = data[i:i + length]
            hex_part = " ".join(f"{b:02x}" for b in chunk)
            ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
            lines.append(f"    {i:04x}   {hex_part:<48}   |{ascii_part}|")
        return "\n".join(lines)

    def is_port_scan(self, src: str, dst: str, port: int) -> bool:
        """True once per window when a source sends SYNs to many different ports."""
        now = time.monotonic()
        seen = self.syn_history.setdefault(src, {})
        for key, when in list(seen.items()):
            if now - when > SCAN_WINDOW:
                del seen[key]
        is_new = (dst, port) not in seen
        seen[(dst, port)] = now
        return is_new and len(seen) == SCAN_PORTS

    def analyze_packet(self, packet: Packet):
        """Callback function invoked by Scapy for each captured packet."""
        self.packet_count += 1
        if self.pcap_out:
            self.captured_packets.append(packet)

        timestamp = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
        pkt_len = len(packet)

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

                # SYN Port Scan heuristic
                if tcp.flags == "S" and self.is_port_scan(src_ip, dst_ip, tcp.dport):
                    security_alerts.append(f"Possible Port Scan: {src_ip} probed {SCAN_PORTS} ports within {SCAN_WINDOW}s")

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
                        # Strip control characters so packet data cannot inject terminal codes
                        qname = "".join(ch if ch.isprintable() else "." for ch in qname)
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
                summary_info = type_name
                if icmp.type in (0, 8):
                    summary_info += f" id={icmp.id} seq={icmp.seq}"

            else:
                self.other_count += 1
                summary_info = packet.summary()

        else:
            self.other_count += 1
            summary_info = packet.summary()

        # Display packet row
        print(f"{Colors.DIM}[{self.packet_count:04d}]{Colors.RESET} "
              f"{timestamp} | "
              f"{proto_color}{proto_str:<9}{Colors.RESET} | "
              f"{src_ip:<15}:{src_port:<5} -> {dst_ip:<15}:{dst_port:<5} | "
              f"Len: {pkt_len:<4} B | "
              f"{summary_info}")

        # Security warnings
        for alert in security_alerts:
            print(f"       {Colors.RED}{Colors.BOLD}[!] SECURITY ALERT: {alert}{Colors.RESET}")

        # Payload Inspection
        if packet.haslayer(Raw):
            payload = packet[Raw].load
            payload_lower = payload.lower()
            if CREDENTIAL_RE.search(payload_lower):
                print(f"       {Colors.RED}{Colors.BOLD}[!] THREAT DETECTED: Plaintext authentication credential in payload!{Colors.RESET}")

            if self.verbose:
                print(f"{Colors.DIM}    ─── Payload Data ({len(payload)} bytes) ───{Colors.RESET}")
                print(f"{Colors.YELLOW}{self.format_hexdump(payload)}{Colors.RESET}\n")

    def start_capture(self):
        """Begin packet sniffing loop."""
        self.start_time = datetime.datetime.now()
        self.print_banner()
        print(f"{Colors.GREEN}[+] NetSentry sniffing active... Press Ctrl+C to stop.{Colors.RESET}\n")

        try:
            sniff(
                iface=self.interface,
                filter=self.bpf_filter or None,
                prn=self.analyze_packet,
                count=self.count,
                store=0
            )
        except PermissionError:
            print(f"\n{Colors.RED}[!] ERROR: Insufficient permissions.{Colors.RESET}")
            print(f"    Please run NetSentry with sudo or Administrator privileges.")
            sys.exit(1)
        except KeyboardInterrupt:
            print(f"\n{Colors.YELLOW}[*] Capture interrupted by user.{Colors.RESET}")
        except Exception as e:
            print(f"\n{Colors.RED}[!] An unexpected error occurred: {e}{Colors.RESET}")
        finally:
            self.print_summary()

    def print_summary(self):
        """Print summary statistics after capture completes."""
        elapsed = (datetime.datetime.now() - self.start_time).total_seconds() if self.start_time else 0.0
        pps = (self.packet_count / elapsed) if elapsed > 0 else 0

        print(f"\n{Colors.CYAN}{Colors.BOLD}================ CAPTURE SESSION SUMMARY ================{Colors.RESET}")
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
  sudo venv/bin/python netsentry.py
  sudo venv/bin/python netsentry.py -i eth0 -f "tcp port 80 or tcp port 443" -v
  sudo venv/bin/python netsentry.py -c 100 -w capture.pcap
  sudo venv/bin/python netsentry.py -f "icmp" --verbose
        """
    )
    parser.add_argument("-i", "--interface", help="Network interface to sniff on (e.g., eth0, wlan0, lo)")
    parser.add_argument("-f", "--filter", default="", help="BPF (Berkeley Packet Filter) syntax filter (e.g., 'tcp', 'port 80')")
    parser.add_argument("-c", "--count", type=int, default=0, help="Number of packets to capture (0 = infinite until Ctrl+C)")
    parser.add_argument("-w", "--write", help="Filepath to save captured packets in .pcap format")
    parser.add_argument("-v", "--verbose", action="store_true", help="Display full Hexdump & ASCII payload for every packet")

    args = parser.parse_args()
    if args.count < 0:
        parser.error("--count cannot be negative")

    # Avoid crashes on Windows consoles or redirected output that lack Unicode
    sys.stdout.reconfigure(errors="replace")
    if os.name == "nt":
        os.system("")  # enables ANSI colors in the Windows terminal

    if os.name != 'nt' and os.geteuid() != 0:
        print(f"{Colors.YELLOW}[!] Warning: Raw socket sniffing generally requires root permissions.")
        print(f"    If packet capture fails or returns no traffic, re-run with: sudo venv/bin/python netsentry.py{Colors.RESET}\n")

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
