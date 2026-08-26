from scapy.all import PcapReader, IP, TCP, UDP
import pandas as pd

def extract_features(pcap_path):
    """
    Reads a PCAP file and extracts network features into a Pandas DataFrame.
    Uses PcapReader to iterate through packets to prevent high memory consumption.
    """
    packets_data = []
    
    with PcapReader(pcap_path) as pcap:
        for pkt in pcap:
            if IP in pkt:
                packet_info = {
                    'src_ip': pkt[IP].src,
                    'dst_ip': pkt[IP].dst,
                    'length': len(pkt),
                    'ttl': pkt[IP].ttl,
                    'protocol': pkt[IP].proto,
                    'src_port': 0,
                    'dst_port': 0,
                    'tcp_flags': 0
                }
                
                if TCP in pkt:
                    packet_info['src_port'] = pkt[TCP].sport
                    packet_info['dst_port'] = pkt[TCP].dport
                    packet_info['tcp_flags'] = int(pkt[TCP].flags)
                elif UDP in pkt:
                    packet_info['src_port'] = pkt[UDP].sport
                    packet_info['dst_port'] = pkt[UDP].dport
                    
                packets_data.append(packet_info)
                
    return pd.DataFrame(packets_data)