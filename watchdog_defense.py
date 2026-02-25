import sys
import time
from scapy.all import sniff, ARP, send, get_if_list, get_if_addr
import logging
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

GATEWAY_IP = "10.12.0.1"
GATEWAY_MAC = "d4:bd:4f:2f:70:4c" 
YOUR_IP = "10.12.30.126"  

def get_correct_interface():
    """Finds the interface that matches YOUR_IP."""
    print(f"[*] Scanning interfaces for IP: {YOUR_IP}...")
    for iface in get_if_list():
        try:
            if get_if_addr(iface) == YOUR_IP:
                print(f"[*] Found correct interface: {iface}")
                return iface
        except:
            continue
    print("[!] ERROR: Could not find interface with your IP. Defaulting to None.")
    return None

def heal_network(attacker_mac, interface):
    print(f"\n[+] ACTION TRIGGERED: Healing Network...")
    print(f"[+] BLOCKING: Attacker {attacker_mac} detected.")
    
    packet = ARP(
        op=2, 
        psrc=GATEWAY_IP, 
        hwsrc=GATEWAY_MAC, 
        pdst="255.255.255.255", 
        hwdst="ff:ff:ff:ff:ff:ff"
    )
    send(packet, count=5, verbose=False, iface=interface)
    print(f"[+] SUCCESS: Restorative packets sent.\n")

def process_packet(packet):
    # print(f"DEBUG: Packet seen from {packet[ARP].psrc}") 

    if packet.haslayer(ARP) and packet[ARP].op == 2:
        try:
            sender_ip = packet[ARP].psrc
            sender_mac = packet[ARP].hwsrc

            if sender_ip == GATEWAY_IP:
                if sender_mac != GATEWAY_MAC:
                    print(f"\n[!] ALERT: ARP Spoofing Detected!")
                    print(f"    - Fake MAC : {sender_mac} (Attacker)")
                    
                    # We pass the detected interface to the healer
                    heal_network(sender_mac, CURRENT_IFACE)
        except IndexError:
            pass

if __name__ == "__main__":
    CURRENT_IFACE = get_correct_interface()
    
    print("==================================================")
    print(f"[*] AUTONOMOUS ARP WATCHDOG INITIALIZED")
    print(f"[*] LISTENING ON: {CURRENT_IFACE}")
    print("==================================================")
    
    try:
        sniff(store=False, prn=process_packet, filter="arp", iface=CURRENT_IFACE)
    except KeyboardInterrupt:
        sys.exit(0)