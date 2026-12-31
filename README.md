# Basic Network Sniffer (CodeAlpha Task 1)

A Python-based network packet sniffer built using Scapy for capturing and analyzing live network traffic.

## 👨‍💻 Author
Muhammad Alee

## 🚀 Features
- Live packet capture (TCP, UDP, ICMP, ARP) over IPv4 and IPv6
- DNS analysis (A, AAAA and CNAME answers)
- Top source IP statistics
- PCAP saving, written to disk as packets arrive
- Option to hide payloads
- Every capture saved in `Desktop/CaptureData/<date_time>/`
- Searchable HTML report with per-packet details and hex view
- Optional password encryption of saved captures
- Colored terminal output

## ⚙️ Installation

```bash
pip install -r requirements.txt
```

On Windows, also install [Npcap](https://npcap.com).

## ▶️ Usage

Run as Administrator (Windows) or with `sudo` (Linux/macOS).

```bash
python network_sniffer.py --list-interfaces
python network_sniffer.py -i Wi-Fi -c 50
python network_sniffer.py -f "udp port 53"
python network_sniffer.py --save --timeout 30
python network_sniffer.py --no-payload
python network_sniffer.py --encrypt -c 100
python network_sniffer.py --decrypt path/to/capture.enc
```

## 📸 Screenshots

![Capture](screenshots/1.PNG)
![Capture](screenshots/2.PNG)

## 🖥️ Window mode

Open the folder in VS Code, open `gui.py` and press **Run**. Press Start, then Stop, then search (`port:443` shows one port). Click a packet for its layers and hex; right-click to filter or follow a stream. Captures are saved to `Desktop/CaptureData`.

## 🔓 Reading your own HTTPS traffic

Needs [Wireshark](https://wireshark.org). Close the browser completely, then in PowerShell:

```powershell
$env:SSLKEYLOGFILE="$env:USERPROFILE\sslkeys.log"
Start-Process chrome
python network_sniffer.py --keylog $env:SSLKEYLOGFILE
```

Browse, then press Ctrl+C. Readable data is saved to `decrypted.txt`. It can contain passwords and cookies: do not share it or the key log, and delete the key log afterwards.

## ⚠️ Legal
Only capture traffic on networks you own or have permission to monitor. PCAP files may contain private data.
