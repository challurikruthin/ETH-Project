import datetime
import threading
import time
from flask import Flask, render_template, jsonify
from scapy.all import sniff, ARP, send

app = Flask(__name__)

# CONFIGURATION: ATTACK RESET TIME (Seconds)
RESET_TIMEOUT = 5  

# GLOBAL STATE
network_data = {
    "status": "Secure",
    "last_attack_time": 0,  # Tracks when the last attack packet was seen
    "logs": [f"[{datetime.datetime.now().strftime('%H:%M:%S')}] System initialized. Monitoring active."],
    "devices": {
        # PASTE YOUR GATEWAY MAC HERE (Colon format: aa:bb:cc...)
        "10.246.68.31": {"mac": "9a:ca:2b:60:d8:cc", "status": "Protected"}, 
        # PASTE YOUR LAPTOP MAC HERE
        "10.246.68.25": {"mac": "50:5a:65:e8:63:bf", "status": "Host"}      
    }
}

def heal_network(target_ip, target_mac):
    """Sends 5 Gratuitous ARP bursts to fix the subnet cache."""
    packet = ARP(
        op=2, 
        psrc=target_ip, 
        hwsrc=target_mac, 
        pdst="255.255.255.255", 
        hwdst="ff:ff:ff:ff:ff:ff"
    )
    send(packet, count=5, verbose=False)

def monitor_logic():
    def process_packet(pkt):
        if pkt.haslayer(ARP) and pkt[ARP].op == 2:
            ip = pkt[ARP].psrc
            mac = pkt[ARP].hwsrc.lower().replace("-", ":")
            
            if ip in network_data["devices"]:
                trusted_mac = network_data["devices"][ip]["mac"].lower()
                
                if mac != trusted_mac:
                    # ATTACK DETECTED
                    network_data["status"] = "Under Attack"
                    network_data["last_attack_time"] = time.time() # Update timestamp
                    
                    timestamp = datetime.datetime.now().strftime('%H:%M:%S')
                    log_entry = f"[{timestamp}] ALERT: Spoofing on {ip}! Fake MAC: {mac}"
                    
                    # Avoid spamming the same log instantly
                    if not network_data["logs"] or network_data["logs"][-1] != log_entry:
                        network_data["logs"].append(log_entry)
                        heal_network(ip, trusted_mac)
                        network_data["logs"].append(f"[{timestamp}] ACTION: Restorative packets broadcasted for {ip}")

    sniff(store=False, prn=process_packet, filter="arp")

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/status')
def get_status():
    # AUTO-RESET LOGIC: Check if attack has stopped
    if network_data["status"] == "Under Attack":
        if time.time() - network_data["last_attack_time"] > RESET_TIMEOUT:
            network_data["status"] = "Secure"
            timestamp = datetime.datetime.now().strftime('%H:%M:%S')
            network_data["logs"].append(f"[{timestamp}] INFO: Attack ceased. Network stability restored.")
            
    return jsonify(network_data)

@app.route('/api/clear_logs', methods=['POST'])
def clear_logs():
    network_data["logs"] = [f"[{datetime.datetime.now().strftime('%H:%M:%S')}] Logs cleared by administrator."]
    return jsonify({"success": True})

if __name__ == '__main__':
    threading.Thread(target=monitor_logic, daemon=True).start()
    app.run(debug=False, port=5000)