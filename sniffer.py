from scapy.all import sniff, Ether, IP, TCP, UDP, ICMP, Raw
from datetime import datetime

class PacketAnalyser:
    def __init__(self):
        """Initialize storage for parsed data and statistics."""
        self.stats = {"TCP": 0, "UDP": 0, "ICMP": 0, "Other": 0}

    def callback(self, packet):
        """Main function called by sniff for each packet."""
        print("\n=== New Packet Captured ===")
        print(f"[Timestamp] {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

        self.eth_info(packet)
        self.ip_info(packet)
        self.transport_info(packet)
        self.application_info(packet)

    def eth_info(self, packet):
        """Extract Ethernet header info."""
        if packet.haslayer(Ether):
            eth_layer = packet[Ether]
            print(f"[Ethernet] Src MAC: {eth_layer.src} -> Dst MAC: {eth_layer.dst} | Type: {eth_layer.type}")

    def ip_info(self, packet):
        """Extract IP header info."""
        if packet.haslayer(IP):
            ip_layer = packet[IP]
            print(f"[IP] {ip_layer.src} -> {ip_layer.dst} | Version: {ip_layer.version}, TTL: {ip_layer.ttl}, Proto: {ip_layer.proto}")

    def transport_info(self, packet):
        """Extract transport layer info (TCP/UDP/ICMP)."""
        if packet.haslayer(TCP):
            tcp_layer = packet[TCP]
            self.stats["TCP"] += 1
            print(f"[TCP] {tcp_layer.sport} -> {tcp_layer.dport} | Flags: {tcp_layer.flags}")

        elif packet.haslayer(UDP):
            udp_layer = packet[UDP]
            self.stats["UDP"] += 1
            print(f"[UDP] {udp_layer.sport} -> {udp_layer.dport}")

        elif packet.haslayer(ICMP):
            icmp_layer = packet[ICMP]
            self.stats["ICMP"] += 1
            print("[ICMP] Echo or control message detected")

        else:
            self.stats["Other"] += 1

    def application_info(self, packet):
        """Detect and analyze application layer data (HTTP/DNS)."""
        if packet.haslayer(TCP):
            tcp = packet[TCP]

            # Check for HTTP
            if tcp.dport == 80 or tcp.sport == 80:
                if packet.haslayer(Raw):
                    payload = packet[Raw].load.decode(errors="ignore")
                    print("🌐 [HTTP] Data detected:")
                    print(payload[:150])  # print first 150 chars

        elif packet.haslayer(UDP):
            udp = packet[UDP]
            # Detect DNS
            if udp.dport == 53 or udp.sport == 53:
                print("🔍 [DNS] Query or response detected")

    def show_summary(self):
        """Display a summary of captured packet statistics."""
        print("\n===== Capture Summary =====")
        for proto, count in self.stats.items():
            print(f"{proto}: {count}")
        print("============================")

# === Running the Sniffer ===
if __name__ == "__main__":
    analyser = PacketAnalyser()
    try:
        sniff(prn=analyser.callback, count=10)  # Capture 10 packets
    except KeyboardInterrupt:
        print("\n[!] Capture stopped by user.")
    finally:
        analyser.show_summary()
