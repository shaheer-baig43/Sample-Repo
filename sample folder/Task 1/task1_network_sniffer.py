"""
TASK 1: Basic Network Sniffer
CodeAlpha Cybersecurity Internship
================================
This program captures network traffic packets and displays:
- Source and Destination IP addresses
- Protocol used (TCP, UDP, ICMP, etc.)
- Payload data (if available)

Libraries used: scapy (for packet capturing)
Run with: sudo python3 task1_network_sniffer.py
(sudo/admin rights required for raw packet access)
"""

# ── Imports ──────────────────────────────────────────────────────────────────
from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
import datetime
import sys

# ── Configuration ─────────────────────────────────────────────────────────────
PACKET_COUNT  = 50        # How many packets to capture (0 = infinite)
NETWORK_IFACE = None      # None = auto-detect. Set to e.g. "eth0" or "wlan0"
SHOW_PAYLOAD  = True      # Set to False to hide raw payload bytes


# ── Helper: map protocol numbers to names ─────────────────────────────────────
PROTOCOL_MAP = {
    1:  "ICMP",
    6:  "TCP",
    17: "UDP",
    58: "ICMPv6",
}


def get_protocol_name(proto_num: int) -> str:
    """Return a human-readable protocol name."""
    return PROTOCOL_MAP.get(proto_num, f"UNKNOWN({proto_num})")


# ── Helper: decode payload safely ─────────────────────────────────────────────
def decode_payload(pkt) -> str:
    """
    Try to read the raw payload as text.
    Falls back to hex if it contains non-printable bytes.
    """
    if pkt.haslayer(Raw):
        raw_data = pkt[Raw].load
        try:
            # Attempt UTF-8 decode for readable text (e.g. HTTP)
            text = raw_data.decode("utf-8", errors="strict")
            # Only show first 200 chars so the terminal doesn't flood
            return text[:200].replace("\n", "\\n").replace("\r", "\\r")
        except UnicodeDecodeError:
            # Binary data → show as hex pairs
            return raw_data.hex()[:200]
    return "(no payload)"


# ── Core: packet handler called for every captured packet ─────────────────────
packet_number = 0  # Global counter so we can number each packet


def handle_packet(pkt):
    """
    Called automatically by Scapy for every captured packet.
    We inspect the IP layer (if present) and print key fields.
    """
    global packet_number

    # We only care about packets that have an IP layer
    if not pkt.haslayer(IP):
        return  # Skip non-IP frames (ARP, raw Ethernet, etc.)

    packet_number += 1
    timestamp   = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
    ip_layer    = pkt[IP]
    src_ip      = ip_layer.src          # Source IP address
    dst_ip      = ip_layer.dst          # Destination IP address
    proto_name  = get_protocol_name(ip_layer.proto)

    # ── Print a separator + summary header ────────────────────────────────────
    print(f"\n{'─'*60}")
    print(f"  Packet #{packet_number}  │  {timestamp}")
    print(f"{'─'*60}")
    print(f"  Protocol   : {proto_name}")
    print(f"  Source IP  : {src_ip}")
    print(f"  Dest IP    : {dst_ip}")

    # ── TCP-specific info ──────────────────────────────────────────────────────
    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        print(f"  Src Port   : {tcp.sport}")
        print(f"  Dst Port   : {tcp.dport}")
        # Decode flag bits into readable names
        flags = []
        if tcp.flags & 0x02: flags.append("SYN")
        if tcp.flags & 0x10: flags.append("ACK")
        if tcp.flags & 0x01: flags.append("FIN")
        if tcp.flags & 0x04: flags.append("RST")
        if tcp.flags & 0x08: flags.append("PSH")
        print(f"  TCP Flags  : {' | '.join(flags) if flags else 'NONE'}")

    # ── UDP-specific info ──────────────────────────────────────────────────────
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        print(f"  Src Port   : {udp.sport}")
        print(f"  Dst Port   : {udp.dport}")

    # ── ICMP-specific info (ping packets) ──────────────────────────────────────
    elif pkt.haslayer(ICMP):
        icmp = pkt[ICMP]
        icmp_types = {0: "Echo Reply (ping response)",
                      8: "Echo Request (ping)",
                      3: "Destination Unreachable",
                      11: "Time Exceeded"}
        icmp_desc = icmp_types.get(icmp.type, f"Type {icmp.type}")
        print(f"  ICMP Type  : {icmp_desc}")

    # ── Payload ────────────────────────────────────────────────────────────────
    if SHOW_PAYLOAD:
        payload = decode_payload(pkt)
        print(f"  Payload    : {payload}")


# ── Entry point ───────────────────────────────────────────────────────────────
def main():
    print("=" * 60)
    print("  CodeAlpha Internship — Task 1: Basic Network Sniffer")
    print("=" * 60)
    print(f"  Capturing {PACKET_COUNT or 'unlimited'} packets...")
    print("  Press Ctrl+C to stop early.\n")

    try:
        sniff(
            iface=NETWORK_IFACE,   # Network interface (None = default)
            prn=handle_packet,     # Function to call per packet
            count=PACKET_COUNT,    # 0 means capture forever
            store=False,           # Don't store packets in RAM
        )
    except PermissionError:
        print("\n[ERROR] Permission denied.")
        print("  → Run with sudo: sudo python3 task1_network_sniffer.py")
        sys.exit(1)
    except KeyboardInterrupt:
        pass  # User pressed Ctrl+C — exit gracefully

    print(f"\n\n  ✓ Done. Captured {packet_number} IP packets.")
    print("=" * 60)


if __name__ == "__main__":
    main()
