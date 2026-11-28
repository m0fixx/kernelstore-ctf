#!/usr/bin/env python3
"""c10-Verifikation: liest die PCAP, folgt dem HTTP-Stream, dekodiert den
X-Audit-Token-Header (base64) -> Flag. (Läuft NICHT in run_all.sh.)
Spieler lösen das mit Wireshark: 'Follow HTTP Stream' + base64 dekodieren."""
import base64, re, sys
from pathlib import Path
from scapy.all import rdpcap, TCP, Raw

PCAP = sys.argv[1] if len(sys.argv) > 1 else str(Path(__file__).resolve().parent.parent / "pcap" / "zahlungsverkehr.pcap")
blob = b"".join(bytes(p[Raw].load) for p in rdpcap(PCAP) if p.haslayer(Raw))
m = re.search(rb"X-Audit-Token:\s*([A-Za-z0-9+/=]+)", blob)
print(base64.b64decode(m.group(1)).decode())
