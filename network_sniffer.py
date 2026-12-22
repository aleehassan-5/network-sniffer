#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════╗
║         Basic Network Sniffer - CodeAlpha Task 1         ║
║              Developed for Cybersecurity Internship      ║
╚══════════════════════════════════════════════════════════╝

Description:
    A Python-based network packet sniffer that captures and analyzes
    live network traffic using the scapy library.

Usage (Windows - run CMD/PowerShell as Administrator):
    python network_sniffer.py               # Capture all packets
    python network_sniffer.py -i Wi-Fi      # Specify interface
    python network_sniffer.py -c 50         # Capture 50 packets
    python network_sniffer.py -f "tcp"      # Filter by protocol
    python network_sniffer.py --save        # Save to PCAP file

Usage (Linux/Mac - requires sudo):
    sudo python3 network_sniffer.py
    sudo python3 network_sniffer.py -i eth0

Requirements:
    pip install scapy colorama
    Windows: also install Npcap from https://npcap.com
    Run with Administrator (Windows) or sudo (Linux/Mac)
"""

import argparse
import ctypes
import datetime
import getpass
import os
import platform
import sys
from collections import defaultdict
from pathlib import Path

import report

# ── Dependency check ─────────────────────────────────────────────────────────
try:
    from scapy.all import (
        sniff, IP, TCP, UDP, ICMP, ARP, DNS, DNSQR, DNSRR,
        Raw, PcapWriter, IPv6, conf
    )
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

try:
    from colorama import Fore, Back, Style, init as colorama_init
    colorama_init(autoreset=True)
    COLORS = True
except ImportError:
    COLORS = False

# Avoid UnicodeEncodeError when output is redirected on Windows
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(errors="replace")

# ── Platform detection ────────────────────────────────────────────────────────
IS_WINDOWS = platform.system().lower() == "windows"
IS_LINUX   = platform.system().lower() == "linux"
IS_MAC     = platform.system().lower() == "darwin"

# ── Color helpers ─────────────────────────────────────────────────────────────
def c(color_code, text):
    if COLORS:
        return f"{color_code}{text}{Style.RESET_ALL}"
    return text

if COLORS:
    RED     = Fore.RED
    GREEN   = Fore.GREEN
    YELLOW  = Fore.YELLOW
    CYAN    = Fore.CYAN
    MAGENTA = Fore.MAGENTA
    BLUE    = Fore.BLUE
    WHITE   = Fore.WHITE
    BOLD    = Style.BRIGHT
else:
    RED = GREEN = YELLOW = CYAN = MAGENTA = BLUE = WHITE = BOLD = ""


# ── Admin / root privilege check (cross-platform) ────────────────────────────
def is_admin() -> bool:
    """Return True if the script is running with elevated privileges."""
    if IS_WINDOWS:
        try:
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception:
            return False
    else:
        # Linux / macOS
        return os.geteuid() == 0


# ── Global statistics tracker ─────────────────────────────────────────────────
class SnifferStats:
    def __init__(self):
        self.total         = 0
        self.tcp_count     = 0
        self.udp_count     = 0
        self.icmp_count    = 0
        self.arp_count     = 0
        self.dns_count     = 0
        self.other_count   = 0
        self.ip_counter    = defaultdict(int)   # src_ip → packet count
        self.start_time    = datetime.datetime.now()
        self.pcap_writer   = None               # set when --save is used
        self.show_payload  = True
        self.rows          = []                 # packets shown in the HTML report

stats = SnifferStats()


# ── Banner ────────────────────────────────────────────────────────────────────
def print_banner():
    banner = r"""
  _   _      _                      _      ____        _  __  __
 | \ | | ___| |___      _____  _ __| | __ / ___| _ __ (_)/ _|/ _| ___ _ __
 |  \| |/ _ \ __\ \ /\ / / _ \| '__| |/ / \___ \| '_ \| | |_| |_ / _ \ '__|
 | |\  |  __/ |_ \ V  V / (_) | |  |   <   ___) | | | | |  _|  _|  __/ |
 |_| \_|\___|\__| \_/\_/ \___/|_|  |_|\_\ |____/|_| |_|_|_| |_|  \___|_|
    """
    print(c(CYAN + BOLD, banner))
    print(c(GREEN,  "  *  CodeAlpha Cybersecurity Internship  |  Task 1: Basic Network Sniffer  *"))
    print(c(YELLOW, "  " + "─" * 70))
    print(c(WHITE,  f"  Platform : {platform.system()} {platform.release()}  |  Python {platform.python_version()}"))
    print(c(YELLOW, "  " + "─" * 70))
    print()


# ── Protocol helpers ──────────────────────────────────────────────────────────
WELL_KNOWN_PORTS = {
    20: "FTP-DATA",  21: "FTP",     22: "SSH",      23: "TELNET",
    25: "SMTP",      53: "DNS",     67: "DHCP",     68: "DHCP",
    80: "HTTP",     110: "POP3",   119: "NNTP",    123: "NTP",
   143: "IMAP",    161: "SNMP",   194: "IRC",     443: "HTTPS",
   445: "SMB",     465: "SMTPS",  587: "SMTP",    993: "IMAPS",
   995: "POP3S",  3306: "MySQL", 3389: "RDP",    5432: "PostgreSQL",
  6379: "Redis",  8080: "HTTP-Alt", 8443: "HTTPS-Alt",
}

def port_label(port: int) -> str:
    svc = WELL_KNOWN_PORTS.get(port, "")
    return f"{port}({svc})" if svc else str(port)

def get_tcp_flags(tcp_pkt) -> str:
    flags = []
    if tcp_pkt.flags & 0x01: flags.append("FIN")
    if tcp_pkt.flags & 0x02: flags.append("SYN")
    if tcp_pkt.flags & 0x04: flags.append("RST")
    if tcp_pkt.flags & 0x08: flags.append("PSH")
    if tcp_pkt.flags & 0x10: flags.append("ACK")
    if tcp_pkt.flags & 0x20: flags.append("URG")
    return "|".join(flags) if flags else "NONE"


# ── Packet analysis helpers ───────────────────────────────────────────────────
def analyze_dns(pkt):
    """Extract DNS query / response details."""
    lines = []
    if pkt.haslayer(DNS):
        dns = pkt[DNS]
        if dns.qr == 0 and dns.qdcount > 0:        # Query
            try:
                qname = dns[DNSQR].qname.decode(errors="replace").rstrip(".")
                lines.append(f"     ├─ DNS Query  : {c(YELLOW, qname)}")
            except Exception:
                pass
        elif dns.qr == 1 and dns.ancount > 0:       # Response
            try:
                qname = dns[DNSQR].qname.decode(errors="replace").rstrip(".")
                lines.append(f"     ├─ DNS Answer : {c(GREEN, qname)}")
                for i in range(dns.ancount):
                    rr = dns.an[i]
                    if rr.type in (1, 5, 28):       # A, CNAME, AAAA
                        value = rr.rdata
                        if isinstance(value, bytes):
                            value = value.decode(errors="replace").rstrip(".")
                        label = {1: "A", 5: "CNAME", 28: "AAAA"}[rr.type]
                        lines.append(f"     ├─ {label:<11}: {c(GREEN, value)}")
            except Exception:
                pass
    return lines


def analyze_payload(pkt):
    """Show a snippet of raw payload if present."""
    if stats.show_payload and pkt.haslayer(Raw):
        raw     = bytes(pkt[Raw].load)
        snippet = raw[:64]
        try:
            text      = snippet.decode("utf-8", errors="replace")
            printable = "".join(ch if 32 <= ord(ch) < 127 else "." for ch in text)
            tail      = "…" if len(raw) > 60 else ""
            return f"     └─ Payload    : {c(MAGENTA, printable[:60])}{tail}"
        except Exception:
            return f"     └─ Payload    : {c(MAGENTA, snippet.hex()[:60])}"
    return None


# ── Main packet callback ──────────────────────────────────────────────────────
def packet_callback(pkt):
    stats.total += 1
    if stats.pcap_writer:
        stats.pcap_writer.write(pkt)        # write straight to disk
    if len(stats.rows) < report.MAX_ROWS:
        stats.rows.append(report.packet_row(pkt, stats.total, stats.show_payload))

    ts  = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
    sep = c(BLUE, "─" * 70)

    # ── ARP ──────────────────────────────────────────────────────────────────
    if pkt.haslayer(ARP):
        stats.arp_count += 1
        arp = pkt[ARP]
        op  = "Request (Who has?)" if arp.op == 1 else "Reply   (Is at)"
        print(
            f"\n{sep}\n"
            f"  [{c(YELLOW, ts)}]  {c(CYAN+BOLD, 'ARP')}  #{stats.total}\n"
            f"     ├─ Operation  : {c(YELLOW, op)}\n"
            f"     ├─ Sender IP  : {c(GREEN,  arp.psrc)}\n"
            f"     ├─ Sender MAC : {c(GREEN,  arp.hwsrc)}\n"
            f"     ├─ Target IP  : {c(RED,    arp.pdst)}\n"
            f"     └─ Target MAC : {c(RED,    arp.hwdst)}\n"
        )
        return

    # ── Non-IP ───────────────────────────────────────────────────────────────
    if pkt.haslayer(IP):
        ip  = pkt[IP]
        ttl = ip.ttl
        proto = ip.proto
    elif pkt.haslayer(IPv6):
        ip  = pkt[IPv6]
        ttl = ip.hlim
        proto = ip.nh
    else:
        stats.other_count += 1
        return

    src = ip.src
    dst = ip.dst
    stats.ip_counter[src] += 1

    # ── ICMP ─────────────────────────────────────────────────────────────────
    if pkt.haslayer(ICMP):
        stats.icmp_count += 1
        icmp = pkt[ICMP]
        icmp_types = {
            0: "Echo Reply",       3: "Dest Unreachable",
            8: "Echo Request",    11: "Time Exceeded",
        }
        itype = icmp_types.get(icmp.type, f"Type {icmp.type}")
        print(
            f"\n{sep}\n"
            f"  [{c(YELLOW, ts)}]  {c(MAGENTA+BOLD, 'ICMP')}  #{stats.total}\n"
            f"     ├─ Src IP     : {c(GREEN, src)}\n"
            f"     ├─ Dst IP     : {c(RED,   dst)}\n"
            f"     ├─ TTL        : {ttl}\n"
            f"     └─ ICMP Type  : {c(YELLOW, itype)}\n"
        )
        return

    # ── ICMPv6 ───────────────────────────────────────────────────────────────
    if pkt.haslayer(IPv6) and not pkt.haslayer(IP) and proto == 58:
        stats.icmp_count += 1
        print(
            f"\n{sep}\n"
            f"  [{c(YELLOW, ts)}]  {c(MAGENTA+BOLD, 'ICMPv6')}  #{stats.total}\n"
            f"     ├─ Src IP     : {c(GREEN, src)}\n"
            f"     ├─ Dst IP     : {c(RED,   dst)}\n"
            f"     ├─ Hop Limit  : {ttl}\n"
            f"     └─ Message    : {c(YELLOW, ip.payload.name)}\n"
        )
        return

    # ── TCP ──────────────────────────────────────────────────────────────────
    if pkt.haslayer(TCP):
        stats.tcp_count += 1
        tcp   = pkt[TCP]
        sport = tcp.sport
        dport = tcp.dport
        flags = get_tcp_flags(tcp)

        dns_lines    = analyze_dns(pkt) if (sport == 53 or dport == 53) else []
        if dns_lines:
            stats.dns_count += 1
        payload_line = analyze_payload(pkt)

        print(
            f"\n{sep}\n"
            f"  [{c(YELLOW, ts)}]  {c(GREEN+BOLD, 'TCP')}  #{stats.total}\n"
            f"     ├─ Src        : {c(GREEN, src)}:{c(CYAN, port_label(sport))}\n"
            f"     ├─ Dst        : {c(RED,   dst)}:{c(CYAN, port_label(dport))}\n"
            f"     ├─ Flags      : {c(YELLOW, flags)}\n"
            f"     ├─ Seq/Ack    : {tcp.seq} / {tcp.ack}\n"
            f"     ├─ Window     : {tcp.window}\n"
            f"     ├─ TTL        : {ttl}"
        )
        for dl in dns_lines:
            print(dl)
        if payload_line:
            print(payload_line)
        else:
            print()
        return

    # ── UDP ──────────────────────────────────────────────────────────────────
    if pkt.haslayer(UDP):
        stats.udp_count += 1
        udp   = pkt[UDP]
        sport = udp.sport
        dport = udp.dport

        dns_lines    = analyze_dns(pkt) if (sport == 53 or dport == 53) else []
        if dns_lines:
            stats.dns_count += 1
        payload_line = analyze_payload(pkt)
        dns_flag     = c(CYAN, " [DNS]") if dns_lines else ""

        print(
            f"\n{sep}\n"
            f"  [{c(YELLOW, ts)}]  {c(BLUE+BOLD, 'UDP')}{dns_flag}  #{stats.total}\n"
            f"     ├─ Src        : {c(GREEN, src)}:{c(CYAN, port_label(sport))}\n"
            f"     ├─ Dst        : {c(RED,   dst)}:{c(CYAN, port_label(dport))}\n"
            f"     ├─ Length     : {udp.len} bytes\n"
            f"     ├─ TTL        : {ttl}"
        )
        for dl in dns_lines:
            print(dl)
        if payload_line:
            print(payload_line)
        else:
            print()
        return

    # ── Other IP protocols ────────────────────────────────────────────────────
    stats.other_count += 1
    proto_name = {
        1: "ICMP", 6: "TCP",  17: "UDP",  41: "IPv6",
       47: "GRE",  50: "ESP", 51: "AH",   89: "OSPF",
    }.get(proto, str(proto))
    print(
        f"\n{sep}\n"
        f"  [{c(YELLOW, ts)}]  {c(WHITE+BOLD, proto_name)}  #{stats.total}\n"
        f"     ├─ Src IP     : {c(GREEN, src)}\n"
        f"     ├─ Dst IP     : {c(RED,   dst)}\n"
        f"     └─ TTL        : {ttl}\n"
    )


# ── Summary report ────────────────────────────────────────────────────────────
def print_summary(save_path=None):
    duration = (datetime.datetime.now() - stats.start_time).total_seconds()
    rate     = stats.total / duration if duration > 0 else 0

    line = c(YELLOW, "  " + "=" * 56)
    print("\n\n" + line)
    print(c(YELLOW + BOLD, "  CAPTURE SUMMARY"))
    print(line)
    rows = [
        ("Total Packets", stats.total),
        ("Duration", f"{duration:.1f}s"),
        ("Capture Rate", f"{rate:.1f} pkt/s"),
        ("TCP", stats.tcp_count),
        ("UDP", stats.udp_count),
        ("ICMP / ICMPv6", stats.icmp_count),
        ("ARP", stats.arp_count),
        ("DNS", stats.dns_count),
        ("Other", stats.other_count),
    ]
    for label, value in rows:
        print(f"  {label:<16}: {value}")

    if stats.ip_counter:
        print("\n  Top Source IPs:")
        top5 = sorted(stats.ip_counter.items(), key=lambda x: x[1], reverse=True)[:5]
        for ip_addr, cnt in top5:
            print(f"    {c(GREEN, ip_addr)} -> {cnt} pkts")

    if save_path:
        print(f"\n  Saved to        : {c(CYAN, save_path)}")
    print(line + "\n")


# ── Argument parser ───────────────────────────────────────────────────────────
def parse_args():
    parser = argparse.ArgumentParser(
        description="CodeAlpha Task 1 — Basic Network Sniffer",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument(
        "-i", "--interface", default=None,
        help="Network interface to sniff\n"
             "  Windows examples : Wi-Fi, Ethernet, 'Local Area Connection'\n"
             "  Linux examples   : eth0, wlan0, ens33",
    )
    parser.add_argument(
        "-c", "--count", type=int, default=0,
        help="Number of packets to capture (0 = unlimited)",
    )
    parser.add_argument(
        "-f", "--filter", default="",
        help='BPF filter string\n'
             '  Examples: "tcp"  "udp port 53"  "host 8.8.8.8"',
    )
    parser.add_argument(
        "--save", action="store_true",
        help="Kept for old commands: captures are now always saved",
    )
    parser.add_argument(
        "--no-payload", action="store_true",
        help="Hide payload contents in the terminal output",
    )
    parser.add_argument(
        "--encrypt", action="store_true",
        help="Protect the saved capture with a password",
    )
    parser.add_argument(
        "--decrypt", metavar="FILE",
        help="Decrypt a capture.enc file and open its report",
    )
    parser.add_argument(
        "--keylog", metavar="FILE",
        help="Decrypt your own browser's HTTPS using its SSLKEYLOGFILE (needs Wireshark)",
    )
    parser.add_argument(
        "--timeout", type=int, default=None,
        help="Stop sniffing after N seconds",
    )
    parser.add_argument(
        "--list-interfaces", action="store_true",
        help="Print available network interfaces and exit",
    )
    return parser.parse_args()


# ── List interfaces helper ────────────────────────────────────────────────────
def list_interfaces():
    """Print all available network interfaces detected by Scapy."""
    try:
        from scapy.arch import get_if_list
        ifaces = get_if_list()
        print(c(CYAN + BOLD, "\n  Available network interfaces:\n"))
        for i, iface in enumerate(ifaces, 1):
            print(c(GREEN, f"    [{i}]  {iface}"))
        print()
    except Exception as e:
        print(c(RED, f"  [x]  Could not list interfaces: {e}"))


# ── Entry point ───────────────────────────────────────────────────────────────
def main():
    print_banner()

    # ── Dependency check ──────────────────────────────────────────────────────
    if not SCAPY_AVAILABLE:
        print(c(RED,    "  [x]  scapy is not installed."))
        print(c(YELLOW, "     Run:  pip install scapy colorama"))
        if IS_WINDOWS:
            print(c(YELLOW, "     Also install Npcap from: https://npcap.com"))
        sys.exit(1)

    args = parse_args()

    # ── List interfaces and exit ──────────────────────────────────────────────
    if args.list_interfaces:
        list_interfaces()
        sys.exit(0)

    if args.decrypt:
        try:
            page = report.decrypt_session(Path(args.decrypt), getpass.getpass("  Password: "))
        except (OSError, ValueError, ImportError) as e:
            sys.exit(f"  [x]  {e}")
        print(f"  [+]  Decrypted into: {page.parent}")
        report.open_file(page)
        return

    # ── Privilege check (cross-platform) ─────────────────────────────────────
    if not is_admin():
        print(c(RED, "  [x]  This script requires elevated privileges."))
        if IS_WINDOWS:
            print(c(YELLOW, "     Right-click CMD / PowerShell → 'Run as Administrator'"))
        else:
            print(c(YELLOW, "     Run with:  sudo python3 network_sniffer.py"))
        sys.exit(1)

    # ── Npcap hint for Windows ────────────────────────────────────────────────
    if IS_WINDOWS:
        try:
            from scapy.arch.windows import get_windows_if_list
        except Exception:
            print(c(YELLOW,
                "  [!]  Could not load Windows interface list.\n"
                "     Make sure Npcap is installed: https://npcap.com\n"
            ))

    # ── Resolve interface ─────────────────────────────────────────────────────
    iface = args.interface or conf.iface

    # ── Startup info ──────────────────────────────────────────────────────────
    print(c(GREEN, f"  [+]  Interface  : {iface}"))
    if args.filter:
        print(c(GREEN, f"  [+]  Filter     : '{args.filter}'"))
    else:
        print(c(GREEN,  "  [+]  Filter     : (none — capturing all traffic)"))
    print(c(GREEN, f"  [+]  Count      : {args.count if args.count else 'unlimited'}"))
    if args.timeout:
        print(c(GREEN, f"  [+]  Timeout    : {args.timeout}s"))
    print(c(YELLOW, "\n  Press  Ctrl+C  to stop capture at any time.\n"))

    # ── Sniff ─────────────────────────────────────────────────────────────────
    if args.keylog:
        if args.no_payload:
            sys.exit("  [x]  --keylog cannot be used with --no-payload.")
        if not report.find_tshark():
            sys.exit("  [x]  Install Wireshark (includes tshark): https://wireshark.org")

    password = None
    if args.encrypt:
        try:
            import cryptography  # noqa: F401
        except ImportError:
            sys.exit("  [x]  Run:  pip install cryptography")
        password = getpass.getpass("  Set a password: ")
        if not password or password != getpass.getpass("  Type it again : "):
            sys.exit("  [x]  Passwords are empty or do not match.")

    stats.show_payload = not args.no_payload
    folder = report.new_session()
    save_path = str(folder / "capture.pcap")
    stats.pcap_writer = PcapWriter(save_path, sync=True)
    print(c(GREEN, f"  [+]  Saving to  : {folder}"))
    stats.start_time = datetime.datetime.now()

    try:
        sniff(
            iface=iface,
            filter=args.filter or None,
            count=args.count,
            timeout=args.timeout,
            prn=packet_callback,
            store=False,
        )
    except KeyboardInterrupt:
        print(c(YELLOW, "\n\n  [!]  Capture interrupted by user."))
    except PermissionError:
        print(c(RED, "\n  [x]  Permission denied."))
        if IS_WINDOWS:
            print(c(YELLOW, "     Run CMD / PowerShell as Administrator."))
        else:
            print(c(YELLOW, "     Run with sudo."))
    except OSError as e:
        # Common on Windows when Npcap is missing or interface name is wrong
        print(c(RED, f"\n  [x]  OS Error: {e}"))
        print(c(YELLOW,
            "     On Windows:\n"
            "       • Install Npcap from https://npcap.com\n"
            "       • Use  --list-interfaces  to find the correct interface name"
        ))
    except Exception as e:
        print(c(RED, f"\n  [x]  Unexpected error: {e}"))
    finally:
        stats.pcap_writer.close()
        if not stats.total:                 # nothing captured: leave no empty folder
            Path(save_path).unlink(missing_ok=True)
            folder.rmdir()
            print_summary()
        else:
            page = report.write_report(folder, stats.rows, stats.total)
            decrypted = None
            if args.keylog:
                try:
                    decrypted = report.decrypt_https(Path(save_path), Path(args.keylog))
                    print(c(GREEN, f"  [+]  HTTPS data : {decrypted}"))
                except (OSError, RuntimeError) as e:
                    print(c(RED, f"  [x]  Decryption failed: {e}"))
            if password:
                save_path = str(report.encrypt_session(folder, password))
            report.give_to_user(folder)
            print_summary(save_path)
            if password:
                print(f'  To view: python network_sniffer.py --decrypt "{save_path}"')
            else:
                report.open_file(page)
                if decrypted:
                    report.open_file(decrypted)


if __name__ == "__main__":
    main()