from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
from datetime import datetime

def packet_callback(packet):

    if packet.haslayer(IP):

        print("\n" + "="*70)
        print("Packet Captured at:", datetime.now().strftime("%H:%M:%S"))
        print("="*70)

        print(f"Source IP          : {packet[IP].src}")
        print(f"Destination IP     : {packet[IP].dst}")

        # Protocol Name
        if packet.haslayer(TCP):
            protocol = "TCP"
            print(f"Protocol           : {protocol}")
            print(f"Source Port        : {packet[TCP].sport}")
            print(f"Destination Port   : {packet[TCP].dport}")

        elif packet.haslayer(UDP):
            protocol = "UDP"
            print(f"Protocol           : {protocol}")
            print(f"Source Port        : {packet[UDP].sport}")
            print(f"Destination Port   : {packet[UDP].dport}")

        elif packet.haslayer(ICMP):
            protocol = "ICMP"
            print(f"Protocol           : {protocol}")

        else:
            protocol = str(packet[IP].proto)
            print(f"Protocol           : {protocol}")

        print(f"Packet Size        : {len(packet)} Bytes")

        # Payload
        if packet.haslayer(Raw):
            payload = packet[Raw].load

            try:
                text = payload.decode("utf-8")
                print("\nPayload (Text):")
                print(text)

            except:
                print("\nPayload (Hex):")
                print(payload[:64].hex())
        else:
            print("\nNo Payload")

print("="*70)
print("        BASIC NETWORK SNIFFER")
print("="*70)
print("Capturing packets... Press Ctrl + C to stop.\n")
sniff(prn=packet_callback, store=False)