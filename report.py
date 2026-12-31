"""Desktop capture folder, HTML packet report and password encryption."""
import base64, datetime, io, json, os, platform, shutil, subprocess, webbrowser, zipfile
from pathlib import Path

MAGIC = b"SNIF1"
MAX_ROWS = 5000          # report limit; the .pcap keeps every packet


def desktop_dir() -> Path:
    home = Path.home()
    if platform.system() == "Windows":
        try:                              # handles OneDrive-redirected Desktop
            import winreg
            key = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as k:
                return Path(os.path.expandvars(winreg.QueryValueEx(k, "Desktop")[0]))
        except OSError:
            pass
    elif os.environ.get("SUDO_USER"):
        home = Path(os.path.expanduser("~" + os.environ["SUDO_USER"]))
    return home / "Desktop"


def give_to_user(path: Path):
    """Under sudo, hand the files back to the normal user."""
    if os.environ.get("SUDO_UID"):
        for p in [path.parent, path, *path.rglob("*")]:
            os.chown(p, int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"]))


def new_session() -> Path:
    folder = desktop_dir() / "CaptureData" / f"{datetime.datetime.now():%Y-%m-%d_%H-%M-%S}"
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def packet_row(pkt, number, show_payload=True) -> dict:
    layers = pkt.layers()
    ip = pkt.getlayer("IP") or pkt.getlayer("IPv6")
    arp = pkt.getlayer("ARP")
    names = [l.__name__ for l in layers]
    proto = next((p for p in ("DNS", "ARP", "TCP", "UDP", "ICMP") if p in names), names[-1])
    if any(n.startswith("ICMPv6") for n in names):
        proto = "ICMPv6"
    l4 = pkt.getlayer("TCP") or pkt.getlayer("UDP")
    details = []
    info = pkt.summary()[:200]
    protocols = {proto.lower()} | {n.lower() for n in names if n in ("TCP", "UDP", "DNS", "ARP", "ICMP")}
    if proto == "ICMPv6":
        protocols.add("icmp")
    payload = bytes(l4.payload) if l4 else b""
    methods = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ", b"HTTP/1.")
    if "tcp" in protocols and payload.startswith(methods):
        proto = "HTTP"
        protocols.add("http")
        info = payload.split(b"\r\n", 1)[0].decode(errors="replace")[:200]
        if show_payload:
            details.append("[HTTP]\n" + payload[:4000].decode(errors="replace"))
    elif "tcp" in protocols and 443 in (l4.sport, l4.dport):
        protocols |= {"https", "tls"}
    for i in range(len(layers)):
        layer = pkt.getlayer(i)
        if layer.name in ("Raw", "Padding"):
            continue
        fields = "\n".join(f"  {f.name} = {layer.getfieldval(f.name)!r}"[:300]
                           for f in layer.fields_desc if f.name != "load")
        details.append(f"[{layer.name}]\n{fields}")
    data = bytes(pkt)
    hexdump = "Payload hidden (--no-payload)"
    if show_payload:
        hexdump = "\n".join(
            f"{o:04x}  {data[o:o+16].hex(' '):<47}  "
            + "".join(chr(b) if 32 <= b < 127 else "." for b in data[o:o+16])
            for o in range(0, len(data), 16))
    else:                                 # DNS records etc. stay, payload does not
        details = [d for d in details if not d.startswith("[Raw")]
    return {
        "n": number,
        "time": datetime.datetime.fromtimestamp(float(pkt.time)).strftime("%H:%M:%S.%f")[:-3],
        "src": ip.src if ip else arp.psrc if arp else getattr(pkt, "src", ""),
        "dst": ip.dst if ip else arp.pdst if arp else getattr(pkt, "dst", ""),
        "sport": l4.sport if l4 else "", "dport": l4.dport if l4 else "",
        "proto": proto, "len": len(data), "info": info if show_payload else proto, "protocols": sorted(protocols),
        "payload": payload[:4000].decode(errors="replace") if show_payload else "",
        "details": "\n\n".join(details), "hex": hexdump,
    }


PAGE = """<!doctype html><meta charset="utf-8"><title>Capture Report</title>
<style>
body{font:14px system-ui,sans-serif;margin:16px}input{padding:8px;width:100%;box-sizing:border-box}
#list{max-height:45vh;overflow:auto;margin:8px 0;border:1px solid #999}
table{border-collapse:collapse;width:100%}td,th{padding:3px 8px;text-align:left;border-bottom:1px solid #ddd}
th{position:sticky;top:0;background:#eee}tbody tr{cursor:pointer}tbody tr:hover,tr.on{background:#cde4ff}
pre{background:#f4f4f4;padding:10px;overflow:auto}
</style>
<h2>Capture Report</h2><p id="sum"></p>
<input id="q" placeholder="Search: IP, protocol (DNS, TCP...), text">
<div id="list"><table><thead><tr><th>#<th>Time<th>Source<th>Destination<th>Protocol<th>Length<th>Info</thead><tbody id="rows"></tbody></table></div>
<h3>Packet details</h3><pre id="d">Click a packet above.</pre><pre id="h"></pre>
<script>
const P=__DATA__,TOTAL=__TOTAL__,$=i=>document.getElementById(i);
function draw(){
  const q=$("q").value.toLowerCase(),f=document.createDocumentFragment();let shown=0;
  for(const p of P){
    const c=[p.n,p.time,p.src,p.dst,p.proto,p.len,p.info];
    if(q&&!c.join(" ").toLowerCase().includes(q))continue;
    const r=document.createElement("tr");shown++;
    for(const v of c)r.insertCell().textContent=v;
    r.onclick=()=>{document.querySelector(".on")?.classList.remove("on");r.className="on";
      $("d").textContent=p.details;$("h").textContent=p.hex};
    f.append(r)}
  $("rows").replaceChildren(f);
  $("sum").textContent=`Showing ${shown} of ${TOTAL} captured packets`}
$("q").oninput=draw;draw();
</script>"""


def write_report(folder: Path, rows: list, total: int) -> Path:
    # packet contents come from the network: escape "<" so they can't break out of <script>
    data = json.dumps(rows).replace("<", "\\u003c")
    path = folder / "report.html"
    path.write_text(PAGE.replace("__TOTAL__", str(total)).replace("__DATA__", data), encoding="utf-8")
    return path


def open_file(path: Path):
    if os.environ.get("SUDO_USER"):       # don't launch a browser as root
        print(f"  Open this file: {path}")
    else:
        webbrowser.open(path.resolve().as_uri())


def find_tshark():
    """tshark comes with Wireshark and does the actual TLS decryption."""
    found = shutil.which("tshark")
    if found:
        return found
    for base in (os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)")):
        exe = Path(base or ".") / "Wireshark" / "tshark.exe"
        if base and exe.exists():
            return str(exe)
    return None


def decrypt_https(pcap: Path, keylog: Path) -> Path:
    """Write the readable HTTP data of TLS/QUIC sessions whose keys are in keylog."""
    result = subprocess.run(
        [find_tshark(), "-r", str(pcap), "-o", f"tls.keylog_file:{keylog.resolve()}",
         "-Y", "http || http2 || http3", "-O", "http,http2,http3,data-text-lines,json,urlencoded-form"],
        capture_output=True, text=True, encoding="utf-8", errors="replace")
    if result.returncode:
        raise RuntimeError(result.stderr.strip())
    out = pcap.parent / "decrypted.txt"
    out.write_text(result.stdout or "Nothing decrypted. Close the browser completely, start it "
                   "with SSLKEYLOGFILE set, then capture again.\n", encoding="utf-8")
    return out


def _fernet(password: str, salt: bytes):
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    key = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode())
    return Fernet(base64.urlsafe_b64encode(key))


def encrypt_session(folder: Path, password: str) -> Path:
    files = [p for p in folder.iterdir() if p.name in ("capture.pcap", "report.html", "decrypted.txt")]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for p in files:
            z.write(p, p.name)
    salt = os.urandom(16)
    out = folder / "capture.enc"
    out.write_bytes(MAGIC + salt + _fernet(password, salt).encrypt(buf.getvalue()))
    for p in files:                       # only after the encrypted copy is written
        p.unlink()
    return out


def decrypt_session(path: Path, password: str) -> Path:
    from cryptography.fernet import InvalidToken
    blob = path.read_bytes()
    if blob[:5] != MAGIC:
        raise ValueError("This is not an encrypted capture file.")
    try:
        plain = _fernet(password, blob[5:21]).decrypt(blob[21:])
    except InvalidToken:
        raise ValueError("Wrong password or damaged file.") from None
    with zipfile.ZipFile(io.BytesIO(plain)) as z:
        for name in ("capture.pcap", "report.html", "decrypted.txt"):
            if name in z.namelist():
                z.extract(name, path.parent)
    return path.parent / "report.html"
