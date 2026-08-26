import argparse
import os
from pcap_parser import extract_features
from anomaly_detector import NetworkAnomalyDetector

def main():
    parser = argparse.ArgumentParser(description="NetSentry-AI: PCAP Network Anomaly Detector")
    parser.add_argument("pcap_file", help="Path to the PCAP file to analyze")
    parser.add_argument("--output", default="results/anomalies.csv", help="Output CSV file path")
    parser.add_argument("--contamination", type=float, default=0.01, help="Expected ratio of anomalies (default: 0.01)")
    
    args = parser.parse_args()
    
    if not os.path.exists(args.pcap_file):
        print(f"[!] Error: File '{args.pcap_file}' not found.")
        return
        
    print(f"[*] Starting NetSentry-AI...")
    print(f"[*] Target PCAP: {args.pcap_file}")
    print("[*] Extracting network features. This may take a while depending on file size...")
    
    df = extract_features(args.pcap_file)
    print(f"[*] Extraction complete. Analyzed {len(df)} IP packets.")
    
    if df.empty:
        print("[!] No IP packets found in the provided PCAP file.")
        return
        
    print(f"[*] Running AI Anomaly Detection (Isolation Forest) | Threshold: {args.contamination}...")
    detector = NetworkAnomalyDetector(contamination=args.contamination)
    anomalies = detector.detect(df)
    
    print(f"[*] Analysis complete. Detected {len(anomalies)} anomalous packets.")
    
    # Heuristic Analysis on the anomalies
    if not anomalies.empty:
        # 1. Port Scan Detection (Single IP hitting unusually high number of ports)
        scan_suspects = anomalies.groupby('src_ip')['dst_port'].nunique()
        scanners = scan_suspects[scan_suspects > 15]
        if not scanners.empty:
            print("\n[!] SUSPICIOUS BEHAVIOR: Possible Port Scanners Detected")
            for ip, ports in scanners.items():
                print(f"    -> IP {ip} scanned {ports} different destination ports.")
                
        # 2. Flooding / DoS Detection (High volume of anomalous packets from single IP)
        volume_suspects = anomalies['src_ip'].value_counts()
        flooders = volume_suspects[volume_suspects > 50]
        if not flooders.empty:
            print("\n[!] SUSPICIOUS BEHAVIOR: Possible Flooding / DDoS Sources")
            for ip, count in flooders.items():
                print(f"    -> IP {ip} transmitted {count} anomalous packets.")
                
        # Exporting results
        os.makedirs(os.path.dirname(args.output), exist_ok=True)
        anomalies.to_csv(args.output, index=False)
        print(f"\n[*] Detailed anomaly report saved to: {args.output}")

if __name__ == "__main__":
    main()