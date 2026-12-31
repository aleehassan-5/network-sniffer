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
        bottom = ttk.PanedWindow(panes, orient="horizontal")
        self.tree = ttk.Treeview(bottom, show="tree")
        self.tree.column("#0", width=520)
        self.details = tk.Text(bottom, height=14, width=75, font=("Consolas", 10), wrap="none")
        bottom.add(self.tree, weight=1)
        bottom.add(self.details, weight=1)
        panes.add(top, weight=3)
        panes.add(bottom, weight=2)
        self.menu = tk.Menu(root, tearoff=False)
        self.table.bind("<Button-3>", self.popup)

        self.status = tk.StringVar(value="Press Start to capture")
        ttk.Label(root, textvariable=self.status, padding=4).pack(fill="x")
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.poll()

    def clear(self):
        self.rows, self.count, self.queue = [], 0, queue.Queue()
        self.table.delete(*self.table.get_children())
        self.clear_details()

    def clear_details(self):
        self.details.delete("1.0", "end")
        self.tree.delete(*self.tree.get_children())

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
        text = " ".join(str(v) for k, v in row.items() if k not in ("protocols", "payload")).lower()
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
        self.clear_details()
        self.show_count()

    def show_details(self, _):
        selected = self.table.selection()
        if not selected:
            return
        row = self.rows[int(selected[0])]
        self.clear_details()
        self.details.insert("1.0", row["hex"])
        frame = f"Frame {row['n']}: {row['len']} bytes, {row['time']}"
        self.tree.insert("", "end", text=frame)
        layer = ""
        for line in row["details"].splitlines():
            if line.startswith("[") and line.endswith("]"):
                layer = self.tree.insert("", "end", text=line[1:-1], open=line == "[HTTP]")
            elif line.strip() and layer:
                self.tree.insert(layer, "end", text=line.strip())

    def popup(self, event):
        item = self.table.identify_row(event.y)
        if not item:
            return
        self.table.selection_set(item)
        row = self.rows[int(item)]
        self.menu.delete(0, "end")
        choices = [("source", row["src"]), ("destination", row["dst"]),
                   ("protocol", row["proto"].lower())]
        if row["dport"] != "":
            choices.append(("port", f"port:{row['dport']}"))
        for label, value in choices:
            self.menu.add_command(label=f"Filter by {label}: {value}",
                                  command=lambda v=value: self.search.set(v))
        self.menu.add_separator()
        if row["sport"] != "":
            self.menu.add_command(label="Follow stream", command=lambda: self.follow(row))
        self.menu.add_command(label="Copy packet details", command=lambda: self.copy(row))
        self.menu.add_command(label="Clear search", command=lambda: self.search.set(""))
        self.menu.tk_popup(event.x_root, event.y_root)

    def copy(self, row):
        self.root.clipboard_clear()
        self.root.clipboard_append(f"{row['details']}\n\n{row['hex']}")

    def stream_text(self, row):
        """Payloads of both directions of this conversation, in capture order."""
        def ends(r):
            return {(r["src"], r["sport"]), (r["dst"], r["dport"])}
        transport = {"tcp", "udp"} & set(row["protocols"])
        parts = [f"--- {r['src']}:{r['sport']} -> {r['dst']}:{r['dport']} ---\n{r['payload']}"
                 for r in self.rows
                 if r["payload"] and ends(r) == ends(row) and transport <= set(r["protocols"])]
        return "\n\n".join(parts) or "No data in this stream."

    def follow(self, row):
        window = tk.Toplevel(self.root)
        window.title("Follow stream")
        text = tk.Text(window, font=("Consolas", 10), wrap="char")
        text.pack(fill="both", expand=True)
        text.insert("1.0", self.stream_text(row))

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
