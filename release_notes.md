# NetSentry-AI v1.0.0

**Release Name:** NetSentry-AI Base Launch

This is the first and final production release (v1.0.0) of NetSentry-AI.

### What's Included:
- **Core PCAP Engine:** Implementation of iterative PCAP reading using Scapy to support large file sizes safely.
- **Machine Learning Integration:** Unsupervised anomaly detection via `scikit-learn` Isolation Forest.
- **Automated Threat Intelligence:** Heuristic detection for common attack vectors (Port Scanning and Volume-based Flooding/DDoS) built on top of the AI anomaly scores.
- **Reporting:** Automatic generation of CSV files containing flagged packets.
- **Environment configurations:** Pre-configured Git ignore, dependencies, and project layout.