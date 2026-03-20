"""
main.py - PCAP Forensics Analyzer Entry Point
Usage:
    python3 main.py -f 2026-02-28-traffic-analysis-exercise.pcap
    python3 main.py -f sample.pcap -o my_report.md
"""
import argparse, json, sys
from datetime import datetime
from pcap_analyzer    import analyze
from report_generator import generate_report

def main():
    parser = argparse.ArgumentParser(description="PCAP Forensics Analyzer")
    parser.add_argument("-f","--file",   required=True, help="Path to PCAP file")
    parser.add_argument("-o","--output", default="",    help="Output report filename")
    args = parser.parse_args()

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_report = args.output or f"forensic_report_{timestamp}.md"
    out_json   = f"forensic_results_{timestamp}.json"

    # Analyze PCAP
    results = analyze(args.file)

    # Print key findings to terminal
    print("\n" + "="*60)
    print("  KEY FINDINGS")
    print("="*60)

    infected = results["infected_host"]
    internal = infected.get("internal_ips", {})
    macs     = infected.get("mac_addresses", {})
    if internal:
        print("\n  Infected Host Candidates:")
        for ip, count in list(internal.items())[:3]:
            mac = macs.get(ip, "Unknown")
            print(f"    IP:  {ip}")
            print(f"    MAC: {mac}")
            print(f"    Packets: {count}")

    beacons = results["beacons"]
    if beacons:
        print(f"\n  C2 Beacons Detected: {len(beacons)}")
        for b in beacons[:3]:
            print(f"    -> {b['ip']} ({b['connections']} connections, {b['avg_interval']}s interval)")

    iocs = results["iocs"]
    print(f"\n  External IPs:  {len(iocs['ips'])}")
    print(f"  Domains:       {len(iocs['domains'])}")
    print(f"  DNS Queries:   {len(results['dns_queries'])}")
    print(f"  HTTP Requests: {len(results['http_requests'])}")

    # Save JSON
    with open(out_json, "w") as f:
        json.dump(results, f, indent=2, default=str)
    print(f"\n[+] Raw results -> {out_json}")

    # Generate markdown report
    generate_report(results, out_report)

    print("\n" + "="*60)
    print("  ANALYSIS COMPLETE")
    print(f"  Report: {out_report}")
    print("="*60)

if __name__ == "__main__":
    main()
