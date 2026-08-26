import random
from scapy.all import IP, TCP, UDP, Raw, wrpcap

def create_sample_pcap(filename="data/sample.pcap"):
    packets = []
    
    # -------------------------------------------------------------------
    # 1. Normal Background Traffic (Web Browsing & DNS)
    # -------------------------------------------------------------------
    normal_ips = ["192.168.1.10", "192.168.1.15", "192.168.1.20"]
    servers = ["93.184.216.34", "8.8.8.8", "1.1.1.1"]
    
    print("[*] Generating background traffic...")
    for _ in range(150):
        src = random.choice(normal_ips)
        dst = random.choice(servers)
        
        # HTTP / HTTPS traffic
        p = IP(src=src, dst=dst) / TCP(sport=random.randint(1024, 65535), dport=random.choice([80, 443]), flags="A") / Raw(load=b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        packets.append(p)
        
        # DNS Query traffic
        p_dns = IP(src=src, dst="8.8.8.8") / UDP(sport=random.randint(1024, 65535), dport=53)
        packets.append(p_dns)

    # -------------------------------------------------------------------
    # 2. Port Scanner Attack Scenario
    # Attacker (10.0.0.50) sweeps 100 ports on a target server (192.168.1.100)
    # -------------------------------------------------------------------
    print("[*] Generating Port Scan attack traffic...")
    scanner_ip = "10.0.0.50"
    target_ip = "192.168.1.100"
    
    for port in range(1, 101):
        # SYN packet sent to sequential ports
        scan_pkt = IP(src=scanner_ip, dst=target_ip) / TCP(sport=random.randint(30000, 60000), dport=port, flags="S")
        packets.append(scan_pkt)

    # -------------------------------------------------------------------
    # 3. DDoS / SYN Flood Attack Scenario
    # Attacker (172.16.0.99) floods target (192.168.1.100) with high volume
    # -------------------------------------------------------------------
    print("[*] Generating DDoS / SYN Flood attack traffic...")
    ddos_ip = "172.16.0.99"
    
    for _ in range(300):
        # Rapid SYN requests targeting web server port 80
        flood_pkt = IP(src=ddos_ip, dst=target_ip) / TCP(sport=random.randint(1024, 65535), dport=80, flags="S")
        packets.append(flood_pkt)

    # Shuffle packets so attacks are mixed with normal traffic
    random.shuffle(packets)

    # Write all generated packets to PCAP file
    wrpcap(filename, packets)
    print(f"[+] Successfully generated '{filename}' with {len(packets)} total packets.")

if __name__ == "__main__":
    create_sample_pcap()