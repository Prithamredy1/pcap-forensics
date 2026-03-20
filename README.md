# Network Forensics PCAP Analyzer

A Python-based network forensics tool that analyzes PCAP files to identify infected hosts, extract IOCs, detect C2 beaconing patterns, and generate forensic incident reports.

## Features

| Feature | Detail |
|---|---|
| Infected host detection | Identifies most active internal IPs by packet count |
| C2 beacon detection | Detects regular-interval connections to external IPs |
| IOC extraction | Pulls external IPs, domains, URLs, user agents |
| DNS analysis | Extracts all DNS queries with source IPs |
| HTTP analysis | Extracts HTTP requests, hosts, user agents |
| Forensic report | Auto-generates markdown incident report |

## Real World Results

Analyzed a real NetSupport RAT infection PCAP (2026-02-28):
- 15,512 packets analyzed
- Infected host identified: 10.2.28.88 (MAC: 00:19:d1:b2:4d:ad)
- 34 C2 beacons detected
- 100 external IP IOCs extracted
- 49 malicious domains identified
- Forensic incident report generated automatically

## Usage
```bash
pip install pyshark scapy --break-system-packages

# Analyze a PCAP file
python3 main.py -f sample.pcap

# Custom output report name
python3 main.py -f sample.pcap -o incident_report.md
```

## Output

- Forensic incident report in Markdown format
- JSON file with raw extracted data
- Terminal summary of key findings

## Tech Stack

Python 3 | Scapy | pyshark | Regex | JSON

**Total cost: Rs.0**

## Legal

See DISCLAIMER.md. Only analyze PCAPs you are authorized to inspect.
