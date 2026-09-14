import argparse
from collections import Counter
from scapy.all import sniff, rdpcap, IP, IPv6, TCP, UDP, ICMP, Raw

def info(pkt):
    if IP in pkt:
        src, dst = pkt[IP].src, pkt[IP].dst
    elif IPv6 in pkt:
        src, dst = pkt[IPv6].src, pkt[IPv6].dst
    else:
        return None
    if TCP in pkt:
        proto, ports = "TCP", f"{pkt[TCP].sport} -> {pkt[TCP].dport}"
    elif UDP in pkt:
        proto, ports = "UDP", f"{pkt[UDP].sport} -> {pkt[UDP].dport}"
    elif ICMP in pkt:
        proto, ports = "ICMP", "-"
    else:
        proto, ports = "OTHER", "-"
    return src, dst, proto, ports

def analyze(packets, wanted):
    counts = Counter()
    shown = 0
    print("\nNETWORK PACKET ANALYZER")
    print("-" * 88)
    print(f"{'No.':<5}{'Protocol':<10}{'Source':<25}{'Destination':<25}{'Ports':<18}")
    print("-" * 88)
    for pkt in packets:
        row = info(pkt)
        if not row: continue
        src, dst, proto, ports = row
        if wanted != "ALL" and proto != wanted: continue
        shown += 1; counts[proto] += 1
        print(f"{shown:<5}{proto:<10}{src[:23]:<25}{dst[:23]:<25}{ports:<18}")
    print("-" * 88)
    print("Packets analyzed:", shown)
    print("Protocol summary:", dict(counts))

def main():
    p = argparse.ArgumentParser(description="Educational packet analyzer using Scapy")
    s = p.add_mutually_exclusive_group(required=True)
    s.add_argument("--pcap")
    s.add_argument("--interface")
    p.add_argument("--count", type=int, default=20)
    p.add_argument("--protocol", choices=["ALL","TCP","UDP","ICMP"], default="ALL")
    a = p.parse_args()
    packets = rdpcap(a.pcap) if a.pcap else sniff(iface=a.interface, count=a.count)
    analyze(packets, a.protocol)

if __name__ == "__main__":
    main()
