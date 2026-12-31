"""Wireshark-style window. Open in VS Code and press Run."""
import queue
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from scapy.all import AsyncSniffer, PcapWriter, conf, rdpcap

import report

COLS = (("n", "#", 60), ("time", "Time", 100), ("src", "Source", 170), ("sport", "Src Port", 70),
        ("dst", "Destination", 170), ("dport", "Dst Port", 70),
        ("proto", "Protocol", 75), ("len", "Length", 65), ("info", "Info", 420))

PROTOCOLS = {"http", "https", "tls", "tcp", "udp", "dns", "arp", "icmp", "icmpv6"}


class App:
    def __init__(self, root):
        self.root, self.sniffer, self.writer = root, None, None
        self.rows, self.queue, self.count = [], queue.Queue(), 0
        self.writer_open = False
        root.title("Network Sniffer")
        root.geometry("1150x700")

        bar = ttk.Frame(root, padding=6)
        bar.pack(fill="x")
        self.ifaces = {i.name: i for i in conf.ifaces.values()}
        self.iface = ttk.Combobox(bar, values=list(self.ifaces), state="readonly", width=28)
        self.iface.set(getattr(conf.iface, "name", str(conf.iface)))
        self.iface.pack(side="left")
        self.start_btn = ttk.Button(bar, text="Start", command=self.start)
        self.stop_btn = ttk.Button(bar, text="Stop", command=self.stop, state="disabled")
        self.open_btn = ttk.Button(bar, text="Open .pcap", command=self.open_pcap)
        for b in (self.start_btn, self.stop_btn, self.open_btn):
            b.pack(side="left", padx=4)
        ttk.Label(bar, text="Search:").pack(side="left", padx=(12, 4))
        self.search = tk.StringVar()
        self.search.trace_add("write", lambda *_: self.refresh())
        ttk.Entry(bar, textvariable=self.search).pack(side="left", fill="x", expand=True)
        self.results = tk.StringVar()
        ttk.Label(bar, textvariable=self.results, width=16).pack(side="left", padx=6)

        panes = ttk.PanedWindow(root, orient="vertical")
        panes.pack(fill="both", expand=True)
        top = ttk.Frame(panes)
        self.table = ttk.Treeview(top, columns=[c[0] for c in COLS], show="headings")
        for key, title, width in COLS:
            self.table.heading(key, text=title)
            self.table.column(key, width=width, stretch=key == "info")
        scroll = ttk.Scrollbar(top, command=self.table.yview)
        self.table.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.table.pack(fill="both", expand=True)
        self.table.bind("<<TreeviewSelect>>", self.show_details)
        self.details = tk.Text(panes, height=14, font=("Consolas", 10), wrap="none")
        panes.add(top, weight=3)
        panes.add(self.details, weight=2)

        self.status = tk.StringVar(value="Press Start to capture")
        ttk.Label(root, textvariable=self.status, padding=4).pack(fill="x")
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.poll()

    def clear(self):
        self.rows, self.count, self.queue = [], 0, queue.Queue()
        self.table.delete(*self.table.get_children())
        self.details.delete("1.0", "end")

    def start(self):
        self.clear()
        try:
            self.folder = report.new_session()
            self.writer = PcapWriter(str(self.folder / "capture.pcap"), sync=True)
            self.sniffer = AsyncSniffer(iface=self.ifaces.get(self.iface.get(), conf.iface),
                                        prn=self.queue.put, store=False)
            self.sniffer.start()
            self.writer_open = True
        except Exception as e:
            self.sniffer = None
            messagebox.showerror("Capture failed", str(e))
            return
        self.start_btn["state"] = self.open_btn["state"] = "disabled"
        self.stop_btn["state"] = "normal"

    def stop(self):
        if not self.sniffer:
            return
        error = getattr(self.sniffer, "exception", None)
        try:
            if self.sniffer.running:
                self.sniffer.stop()
        except Exception as e:
            error = e
        self.sniffer = None
        self.drain(limit=None)
        self.writer.close()
        self.writer_open = False
        self.start_btn["state"] = self.open_btn["state"] = "normal"
        self.stop_btn["state"] = "disabled"
        if not self.count:                      # leave no empty folder behind
            (self.folder / "capture.pcap").unlink(missing_ok=True)
            self.folder.rmdir()
            self.status.set("No packets captured. Try another interface.")
        else:
            report.give_to_user(self.folder)
            self.status.set(f"Stopped: {self.count} packets saved in {self.folder}")
        if error:
            messagebox.showerror("Capture failed", f"{error}\n\nIs Npcap installed? Try running as Administrator.")

    def matches(self, row):
        words = self.search.get().lower().split()
        if not words:
            return True
        text = " ".join(str(v) for k, v in row.items() if k != "protocols").lower()
        ports = (str(row["sport"]), str(row["dport"]))
        # "port:443" matches that exact port; other words match any text
        def match(w):
            if w.startswith("port:"):
                return w[5:] in ports
            if w in PROTOCOLS:              # like Wireshark: protocol, not any text
                return w in row["protocols"]
            return w in text
        return all(match(w) for w in words)

    def insert(self, index):
        row = self.rows[index]
        if self.matches(row):
            self.table.insert("", "end", iid=str(index), values=[row[c[0]] for c in COLS])

    def drain(self, limit=300):
        done = 0
        while not self.queue.empty() and (limit is None or done < limit):
            pkt = self.queue.get()
            if self.writer_open:
                self.writer.write(pkt)
            self.add_row(pkt)
            done += 1
        if done:
            follow = self.table.yview()[1] > 0.95
            if follow and self.table.get_children():
                self.table.see(self.table.get_children()[-1])

    def add_row(self, pkt):
        self.count += 1
        if len(self.rows) < 20000:              # keep the window responsive
            self.rows.append(report.packet_row(pkt, self.count))
            self.insert(len(self.rows) - 1)

    def show_count(self):
        shown = len(self.table.get_children())
        self.results.set(f"{shown} results" if self.search.get().strip() else "")

    def poll(self):
        self.drain()
        self.show_count()
        if self.sniffer:
            self.status.set(f"Capturing... {self.count} packets")
            thread = getattr(self.sniffer, "thread", None)
            if thread and not thread.is_alive():
                self.stop()
        self.root.after(200, self.poll)

    def refresh(self):
        self.table.delete(*self.table.get_children())
        for i in range(len(self.rows)):
            self.insert(i)
        self.details.delete("1.0", "end")
        self.show_count()

    def show_details(self, _):
        selected = self.table.selection()
        if selected:
            row = self.rows[int(selected[0])]
            self.details.delete("1.0", "end")
            self.details.insert("1.0", f"{row['details']}\n\n{row['hex']}")

    def open_pcap(self):
        path = filedialog.askopenfilename(filetypes=[("Capture files", "*.pcap *.pcapng")])
        if not path:
            return
        try:
            packets = rdpcap(path)
        except Exception as e:
            messagebox.showerror("Cannot open file", str(e))
            return
        self.clear()
        self.writer_open = False
        for pkt in packets:
            self.add_row(pkt)
        self.status.set(f"Opened {path}: {self.count} packets")

    def close(self):
        self.stop()
        self.root.destroy()


if __name__ == "__main__":
    window = tk.Tk()
    App(window)
    window.mainloop()
