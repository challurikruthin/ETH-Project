import time
from scapy.all import sniff, ARP, send
from network_scanner import scan_network

# 1. Initialize Trusted List
TRUSTED_DEVICES = scan_network("10.12.0.0/24")

def heal_device(target_ip, target_mac):
    # Sends a correction packet for ANY device on the network
    packet = ARP(op=2, psrc=target_ip, hwsrc=target_mac, 
                 pdst="255.255.255.255", hwdst="ff:ff:ff:ff:ff:ff")
    send(packet, count=5, verbose=False)

def monitor_callback(packet):
    if packet.haslayer(ARP) and packet[ARP].op == 2:
        psrc = packet[ARP].psrc
        hwsrc = packet[ARP].hwsrc

        # Check if the IP is in our trusted list
        if psrc in TRUSTED_DEVICES:
            if hwsrc != TRUSTED_DEVICES[psrc]:
                print(f"[!] ATTACK DETECTED on {psrc}!")
                # Trigger Healing
                heal_device(psrc, TRUSTED_DEVICES[psrc])
                # In your final version, add code here to update the Flask network_data

print("[*] Dashboard Backend Active. Monitoring Subnet...")
sniff(store=False, prn=monitor_callback, filter="arp")