#!/usr/bin/env python3
"""
================================================================================
NetSentry — Network Packet Analyzer (GUI Edition)
CODSOFT Internship: Cybersecurity Task 1
================================================================================
Desktop GUI interface for NetSentry using Tkinter, ttk, and Scapy.
Provides real-time packet table, layer tree inspector, hexdump viewer,
live stats counter, BPF filtering, keyword search, and a PCAP save dialog.
================================================================================
"""

import sys
import os
import threading
import queue
import datetime
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

try:
    from scapy.all import (
        sniff,
        conf,
        wrpcap,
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
        self.root.geometry("1100x700")
        self.root.minsize(900, 600)

        # State variables
        self.is_sniffing = False
        self.sniff_thread = None
        self.stop_event = None
        self.packet_queue = queue.Queue()  # capture thread -> GUI thread
        self.rows = []  # every table row, including those hidden by search
        self.packets_list = []
        self.packet_count = 0
        self.tcp_count = 0
        self.udp_count = 0
        self.icmp_count = 0
        self.dns_count = 0
        self.arp_count = 0
        self.other_count = 0

        self.setup_ui()
        self._drain_queue()

    def setup_ui(self):
        self.style = ttk.Style()
        self.style.theme_use("clam")

        # Top Control Frame
        top_frame = ttk.LabelFrame(self.root, text=" Capture Controls & Filtering ", padding=10)
        top_frame.pack(fill=tk.X, padx=10, pady=5)

        # Interface Selector
        ttk.Label(top_frame, text="Interface:").grid(row=0, column=0, padx=5, sticky=tk.W)
        interfaces = [i.name for i in conf.ifaces.values()]  # readable names on Windows too

        interface_options = ["Default"] + interfaces

        self.iface_combo = ttk.Combobox(
            top_frame,
            values=interface_options,
            width=35
        )

        self.iface_combo.set("Default")
        self.iface_combo.grid(row=0, column=1, padx=5)

        # BPF Filter
        ttk.Label(top_frame, text="BPF Filter:").grid(row=0, column=2, padx=5, sticky=tk.W)
        self.filter_entry = ttk.Entry(top_frame, width=22)
        self.filter_entry.insert(0, "")
        self.filter_entry.grid(row=0, column=3, padx=5)

        # Buttons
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
        self.search_var.trace_add("write", self.on_search)
        self.search_entry = ttk.Entry(top_frame, textvariable=self.search_var, width=15)
        self.search_entry.grid(row=0, column=9, padx=5)

        # Status Bar
        self.status_var = tk.StringVar(value="Status: Ready | Total: 0 | TCP: 0 | UDP: 0 | ICMP: 0 | DNS: 0 | ARP: 0 | Other: 0")
        status_bar = tk.Label(self.root, textvariable=self.status_var, anchor=tk.W, bg="#0f172a", fg="#38bdf8", font=("Consolas", 9), padx=10, pady=3)
        status_bar.pack(fill=tk.X, padx=10, pady=(0, 5))

        # Paned Window
        paned = ttk.PanedWindow(self.root, orient=tk.VERTICAL)
        paned.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)

        # Table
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

        # Bottom Inspector
        bottom_frame = ttk.Frame(paned)
        paned.add(bottom_frame, weight=2)

        bot_paned = ttk.PanedWindow(bottom_frame, orient=tk.HORIZONTAL)
        bot_paned.pack(fill=tk.BOTH, expand=True)

        # Layer Tree
        layer_frame = ttk.LabelFrame(bot_paned, text=" Packet Layers & Details ", padding=5)
        bot_paned.add(layer_frame, weight=1)

        self.layer_tree = ttk.Treeview(layer_frame, show="tree")
        self.layer_tree.pack(fill=tk.BOTH, expand=True)

        # Hexdump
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

        # Each capture gets its own stop flag, so an old thread can never be revived
        self.stop_event = threading.Event()
        self.sniff_thread = threading.Thread(target=self._sniff_worker, args=(iface, bpf, self.stop_event), daemon=True)
        self.sniff_thread.start()

    def _sniff_worker(self, iface, bpf, stop):
        def handle(packet):
            if not stop.is_set():
                self.packet_queue.put((datetime.datetime.now(), packet))

        sock = None
        try:
            sock = conf.L2listen(iface=iface, filter=bpf or None)
            # Wake up twice a second to check the stop flag, even with no traffic
            while not stop.is_set():
                sniff(opened_socket=sock, prn=handle, timeout=0.5, store=0)
        except Exception as e:
            self.root.after(0, lambda err=e: messagebox.showerror("Capture Error", f"Failed to capture packets:\n{err}\n\nTip: Ensure you have admin/root rights."))
            self.root.after(0, self.stop_capture)
        finally:
            if sock is not None:
                sock.close()

    def _drain_queue(self):
        # All counters and widgets are updated here, on the GUI thread only.
        # A batch limit keeps the window responsive during heavy traffic.
        for _ in range(200):
            try:
                seen_at, packet = self.packet_queue.get_nowait()
            except queue.Empty:
                break
            self._packet_callback(packet, seen_at)
        self.root.after(100, self._drain_queue)

    def _packet_callback(self, packet, seen_at):
        self.packet_count += 1
        self.packets_list.append(packet)

        timestamp = seen_at.strftime("%H:%M:%S.%f")[:-3]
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
        self._insert_row(row_data)

    def _matches(self, item):
        q = self.search_var.get().lower()
        return any(q in str(v).lower() for v in self.tree.item(item, "values"))

    def _insert_row(self, row_data):
        item = self.tree.insert("", tk.END, values=row_data)
        self.rows.append(item)
        if self._matches(item):
            self.tree.yview_moveto(1.0)
        else:
            self.tree.detach(item)
        state = "Sniffing..." if self.is_sniffing else "Stopped"
        self.status_var.set(f"Status: {state} | Total: {self.packet_count} | TCP: {self.tcp_count} | UDP: {self.udp_count} | ICMP: {self.icmp_count} | DNS: {self.dns_count} | ARP: {self.arp_count} | Other: {self.other_count}")

    def stop_capture(self):
        self.is_sniffing = False
        if self.stop_event:
            self.stop_event.set()
        self.btn_start.config(state=tk.NORMAL)
        self.btn_stop.config(state=tk.DISABLED)
        self.status_var.set(f"Status: Stopped | Total: {self.packet_count} | TCP: {self.tcp_count} | UDP: {self.udp_count} | ICMP: {self.icmp_count} | DNS: {self.dns_count} | ARP: {self.arp_count} | Other: {self.other_count}")

    def clear_capture(self):
        self.tree.delete(*self.rows)
        self.rows.clear()
        self.layer_tree.delete(*self.layer_tree.get_children())
        self.hex_text.delete("1.0", tk.END)
        self.packets_list.clear()
        self.packet_queue = queue.Queue()  # drop packets not yet shown
        self.packet_count = 0
        self.tcp_count = 0
        self.udp_count = 0
        self.arp_count = 0
        self.icmp_count = 0
        self.dns_count = 0
        self.other_count = 0
        state = "Sniffing..." if self.is_sniffing else "Ready"
        self.status_var.set(f"Status: {state} | Total: 0 | TCP: 0 | UDP: 0 | ICMP: 0 | DNS: 0 | ARP: 0 | Other: 0")
    def save_pcap(self):
        if not self.packets_list:
            messagebox.showwarning("Save PCAP", "No packets captured to save.")
            return
        filepath = filedialog.asksaveasfilename(defaultextension=".pcap", filetypes=[("PCAP files", "*.pcap"), ("All files", "*.*")])
        if filepath:
            try:
                wrpcap(filepath, self.packets_list)
                messagebox.showinfo("Success", f"Saved {len(self.packets_list)} packets to:\n{filepath}")
            except Exception as e:
                messagebox.showerror("Save Error", f"Failed to write PCAP file:\n{e}")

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

        self.hex_text.delete("1.0", tk.END)
        raw_data = bytes(pkt)
        lines = []
        for i in range(0, len(raw_data), 16):
            chunk = raw_data[i:i + 16]
            hex_part = " ".join(f"{b:02x}" for b in chunk)
            ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
            lines.append(f"{i:04x}   {hex_part:<48}   |{ascii_part}|")
        self.hex_text.insert(tk.END, "\n".join(lines))

    def on_search(self, *args):
        # Re-check every row, so hidden ones come back in their original order
        for item in self.rows:
            if self._matches(item):
                self.tree.move(item, "", tk.END)
            else:
                self.tree.detach(item)

def main():
    root = tk.Tk()
    app = NetSentryGUI(root)
    root.mainloop()

if __name__ == "__main__":
    main()