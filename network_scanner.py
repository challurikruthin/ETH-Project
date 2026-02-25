from scapy.all import ARP, Ether, srp

def scan_network(ip_range="10.246.68.0/24"):
    print(f"[*] Scanning network: {ip_range}...")
    # Create broadcast ARP request
    arp = ARP(pdst=ip_range)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether/arp

    # Send and receive
    ans, unans = srp(packet, timeout=3, verbose=False)

    trusted_devices = {}
    for sent, received in ans:
        # Normalize MAC to lowercase with colons for consistency
        mac = received.hwsrc.lower().replace("-", ":")
        trusted_devices[received.psrc] = mac
    
    return trusted_devices

if __name__ == "__main__":
    devices = scan_network()
    print("\n[+] Discovery Complete. Trusted Devices:")
    for ip, mac in devices.items():
        print(f"{ip} : {mac}")