"""
pcap_analyzer.py - Network Forensics PCAP Analyzer
Extracts IOCs, detects C2 beaconing, identifies infected hosts
"""
from scapy.all import rdpcap, IP, TCP, UDP, DNS, DNSQR, Raw, Ether
from collections import defaultdict, Counter
from datetime import datetime
import re, json, os

# Known malicious/suspicious ports
SUSPICIOUS_PORTS = {
    4444: "Metasploit default",
    1337: "Common backdoor",
    8080: "Proxy/C2",
    8443: "Alt HTTPS C2",
    443:  "HTTPS (check for C2)",
    80:   "HTTP (check for C2)",
}

# C2 beaconing detection threshold
BEACON_THRESHOLD    = 5    # min connections to same IP
BEACON_TIME_WINDOW  = 300  # seconds — regular intervals = beaconing

def load_pcap(path):
    print(f"[*] Loading PCAP: {path}")
    packets = rdpcap(path)
    print(f"    -> {len(packets)} packets loaded")
    return packets

def extract_ips(packets):
    src_ips = Counter()
    dst_ips = Counter()
    connections = defaultdict(set)
    for pkt in packets:
        if IP in pkt:
            src = pkt[IP].src
            dst = pkt[IP].dst
            src_ips[src] += 1
            dst_ips[dst] += 1
            if TCP in pkt:
                connections[src].add((dst, pkt[TCP].dport))
    return src_ips, dst_ips, connections

def extract_dns(packets):
    dns_queries  = []
    dns_responses = []
    for pkt in packets:
        if DNS in pkt:
            if pkt[DNS].qr == 0 and DNSQR in pkt:
                query = pkt[DNSQR].qname.decode(errors="ignore").rstrip(".")
                src   = pkt[IP].src if IP in pkt else "Unknown"
                dns_queries.append({"query": query, "src": src})
            elif pkt[DNS].qr == 1 and DNSQR in pkt:
                query = pkt[DNSQR].qname.decode(errors="ignore").rstrip(".")
                dns_responses.append(query)
    return dns_queries, dns_responses

def extract_http(packets):
    http_requests = []
    for pkt in packets:
        if TCP in pkt and Raw in pkt:
            try:
                payload = pkt[Raw].load.decode(errors="ignore")
                if payload.startswith(("GET ", "POST ", "PUT ", "HEAD ")):
                    lines  = payload.split("\r\n")
                    method = lines[0]
                    host   = ""
                    ua     = ""
                    for line in lines[1:]:
                        if line.lower().startswith("host:"):
                            host = line.split(":",1)[1].strip()
                        if line.lower().startswith("user-agent:"):
                            ua = line.split(":",1)[1].strip()
                    http_requests.append({
                        "src":    pkt[IP].src if IP in pkt else "Unknown",
                        "dst":    pkt[IP].dst if IP in pkt else "Unknown",
                        "method": method[:100],
                        "host":   host,
                        "ua":     ua[:100],
                    })
            except Exception:
                pass
    return http_requests

def detect_beaconing(packets):
    ip_times = defaultdict(list)
    for pkt in packets:
        if IP in pkt and TCP in pkt:
            dst = pkt[IP].dst
            if not dst.startswith(("10.","192.168.","172.")):
                ip_times[dst].append(float(pkt.time))
    beacons = []
    for ip, times in ip_times.items():
        if len(times) < BEACON_THRESHOLD:
            continue
        times.sort()
        intervals = [times[i+1]-times[i] for i in range(len(times)-1)]
        if not intervals:
            continue
        avg_interval = sum(intervals) / len(intervals)
        variance     = sum((x-avg_interval)**2 for x in intervals) / len(intervals)
        regularity   = 1 - min(variance / (avg_interval**2 + 1), 1)
        if regularity > 0.6 and avg_interval < 600:
            beacons.append({
                "ip":           ip,
                "connections":  len(times),
                "avg_interval": round(avg_interval, 2),
                "regularity":   round(regularity, 3),
                "first_seen":   datetime.fromtimestamp(times[0]).strftime("%Y-%m-%d %H:%M:%S"),
                "last_seen":    datetime.fromtimestamp(times[-1]).strftime("%Y-%m-%d %H:%M:%S"),
            })
    beacons.sort(key=lambda x: x["regularity"], reverse=True)
    return beacons

def extract_iocs(packets, dns_queries, http_requests):
    iocs = {"ips": set(), "domains": set(), "urls": set(), "user_agents": set()}
    for pkt in packets:
        if IP in pkt:
            src = pkt[IP].src
            dst = pkt[IP].dst
            for ip in [src, dst]:
                if not ip.startswith(("10.","192.168.","172.","127.")):
                    iocs["ips"].add(ip)
    for q in dns_queries:
        domain = q["query"]
        if domain and len(domain) > 3:
            iocs["domains"].add(domain)
    for req in http_requests:
        if req["host"]:
            iocs["domains"].add(req["host"])
        if req["ua"]:
            iocs["user_agents"].add(req["ua"])
    return {k: list(v) for k, v in iocs.items()}

def identify_infected_host(packets, dns_queries):
    internal_ips = Counter()
    hostnames    = {}
    usernames    = {}
    mac_addresses = {}
    for pkt in packets:
        if IP in pkt:
            src = pkt[IP].src
            if src.startswith("10.2.28."):
                internal_ips[src] += 1
                if Ether in pkt:
                    mac_addresses[src] = pkt[Ether].src
    for q in dns_queries:
        src    = q.get("src","")
        domain = q.get("query","")
        if src.startswith("10.2.28.") and domain:
            if src not in hostnames:
                hostnames[src] = []
            hostnames[src].append(domain)
    for pkt in packets:
        if TCP in pkt and Raw in pkt:
            try:
                payload = pkt[Raw].load.decode(errors="ignore")
                user_match = re.search(r"(?:user=|username=|USER )([a-zA-Z0-9._-]+)", payload, re.IGNORECASE)
                if user_match and IP in pkt:
                    src = pkt[IP].src
                    if src.startswith("10.2.28."):
                        usernames[src] = user_match.group(1)
            except Exception:
                pass
    most_active = internal_ips.most_common(5)
    return {
        "internal_ips":  dict(most_active),
        "mac_addresses": mac_addresses,
        "hostnames":     hostnames,
        "usernames":     usernames,
    }

def analyze(pcap_path):
    print(f"\n{'='*60}")
    print(f"  PCAP FORENSICS ANALYZER")
    print(f"  File: {os.path.basename(pcap_path)}")
    print(f"{'='*60}\n")
    packets = load_pcap(pcap_path)
    print("\n[Phase 1] Extracting IPs and connections...")
    src_ips, dst_ips, connections = extract_ips(packets)
    print(f"    -> {len(src_ips)} source IPs, {len(dst_ips)} destination IPs")
    print("\n[Phase 2] Extracting DNS queries...")
    dns_queries, dns_responses = extract_dns(packets)
    print(f"    -> {len(dns_queries)} DNS queries")
    print("\n[Phase 3] Extracting HTTP traffic...")
    http_requests = extract_http(packets)
    print(f"    -> {len(http_requests)} HTTP requests")
    print("\n[Phase 4] Detecting C2 beaconing...")
    beacons = detect_beaconing(packets)
    print(f"    -> {len(beacons)} potential C2 beacon(s) detected")
    print("\n[Phase 5] Extracting IOCs...")
    iocs = extract_iocs(packets, dns_queries, http_requests)
    print(f"    -> {len(iocs['ips'])} external IPs")
    print(f"    -> {len(iocs['domains'])} domains")
    print(f"    -> {len(iocs['user_agents'])} user agents")
    print("\n[Phase 6] Identifying infected host...")
    infected = identify_infected_host(packets, dns_queries)
    results = {
        "pcap_file":     os.path.basename(pcap_path),
        "total_packets": len(packets),
        "top_src_ips":   dict(src_ips.most_common(10)),
        "top_dst_ips":   dict(dst_ips.most_common(10)),
        "dns_queries":   dns_queries[:50],
        "http_requests": http_requests[:20],
        "beacons":       beacons,
        "iocs":          iocs,
        "infected_host": infected,
    }
    return results
