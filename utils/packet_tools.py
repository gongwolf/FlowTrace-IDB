from datetime import datetime
from scapy.all import IP, TCP, UDP, ICMP, ARP,Ether
import ipaddress
from datetime import datetime, timezone, timedelta
import pandas as pd
from datetime import datetime


PAYLOAD_LENGTH_TO_LOAD = 1500

common_ports = {
    20: "FTP-Data", 
    21: "FTP", 
    22: "SSH", 
    23: "Telnet", 
    25: "SMTP",
    53: "DNS", 
    67: "DHCP Server", 
    68: "DHCP Client", 
    69: "TFTP",
    80: "HTTP", 
    110: "POP3", 
    123: "NTP", 
    135: "RPC", 
    137: "NetBIOS-Name",
    138: "NetBIOS-Datagram", 
    139: "NetBIOS-Session", 
    143: "IMAP",
    161: "SNMP", 
    162: "SNMP-Trap", 
    179: "BGP", 
    389: "LDAP", 
    443: "HTTPS",
    445: "SMB", 
    465: "SMTPS", 
    5060: "SIP", 
    5900: "VNC", 
    993: "IMAPS",
    995: "POP3S", 
    2049: "NFS", 
    3389: "RDP", 
    8000: "Web Dev",
    8080: "HTTP-alt", 
    8443: "HTTPS-alt", 
    1812: "RADIUS",
    31337: "Back Orifice", 12345: "NetBus"
}


def classify_top_k_roles(r, k=3):
    role_scores = {}

    def score(name, value, weight=1):
        if value > 0:
            role_scores[name] = role_scores.get(name, 0) + value * weight

    score('Web Server', r.get('Port 80 (HTTP) Seen', 0) + r.get('Port 443 (HTTPS) Seen', 0) + r.get('Port 8080 (HTTP-alt) Seen', 0)+ r.get('Port 8443 (HTTP-alt) Seen', 0), weight=1.0)
    score('DNS Server', r.get('Port 53 (DNS) Seen', 0) + r.get('UDP DNS Queries', 0), weight=1.0)
    score('Mail Server', sum(r.get(f'Port {p} ({common_ports[p]}) Seen', 0) for p in [25, 110, 143, 465, 993, 995]), weight=1.0)
    score('File Server', sum(r.get(f'Port {p} ({common_ports[p]}) Seen', 0) for p in [445, 2049]), weight=1.0)
    score('RDP Host', r.get('Port 3389 (RDP) Seen', 0), weight=1.0)
    score('SSH Server', r.get('Port 22 (SSH) Seen', 0), weight=1.0)
    score('NTP Server', r.get('Port 123 (NTP) Seen', 0) + r.get('NTP Queries', 0), weight=1.0)
    score('SNMP Device', r.get('Port 161 (SNMP) Seen', 0), weight=1.0)
    score('VoIP Device', r.get('Port 5060 (SIP) Seen', 0), weight=1.0)
    score('Scanner', r.get('ICMP Echo Req', 0), weight=2.0)  # give more emphasis to scanning
    # score('Gateway', r.get('External Comm', 0), weight=1.5)
    score('Client', r.get('Client SYNs', 0), weight=1.0)

    if not role_scores:
        return 'Unknown', 0

    total_score = sum(role_scores.values())
    top_roles = sorted(role_scores.items(), key=lambda x: x[1], reverse=True)
    top_k_roles = ', '.join([role for role, _ in top_roles[:k]])
    return top_k_roles, total_score

def get_direction(src_ip_ref, dst_ip_ref, packet_src, packet_dst):
    if packet_src == src_ip_ref and packet_dst == dst_ip_ref:
        return 'forward'
    elif packet_src == dst_ip_ref and packet_dst == src_ip_ref:
        return 'reverse'
    return 'unknown'

def parse_tcp(pkt, ip, src_ip, dst_ip):
    tcp = pkt[TCP]
    payload = bytes(tcp.payload)
    flags = str(tcp.flags)
    return {
        'Protocol': 'TCP',
        'Source Port': tcp.sport,
        'Destination Port': tcp.dport,
        'Payload Length': len(payload),
        'TCP Flags': flags,
        'FIN Flag': int('F' in flags),
        'SYN Flag': int('S' in flags),
        'RST Flag': int('R' in flags),
        'ACK Flag': int('A' in flags),
        'PSH Flag': int('P' in flags),
        'URG Flag': int('U' in flags),
        'CWE Flag': int('C' in flags),
        'ECE Flag': int('E' in flags),
        'Window Size': tcp.window,
        'Header Length': tcp.dataofs * 4,
        'Segment Size': len(tcp),
        'Seq Num': tcp.seq,
        'Ack Num': tcp.ack,
        'TCP Flag Bits': tcp.flags.value,
        'Session ID': f"{ip.src}:{tcp.sport}-{ip.dst}:{tcp.dport}",
        'Is SYN': int(tcp.flags == 'S'),
        'Is SYN-ACK': int(tcp.flags == 'SA'),
        'Is ACK': int(tcp.flags == 'A') and tcp.seq == 1,
        'Payload Raw': payload[:PAYLOAD_LENGTH_TO_LOAD].decode('utf-8', errors='ignore'),
        'Is HTTP Req': int(payload.startswith(b'GET') or payload.startswith(b'POST')),
        'Is HTTP Resp': int(b'HTTP/1.' in payload)
    }

def parse_udp(pkt, ip):
    udp = pkt[UDP]
    payload = bytes(udp.payload)
    payload_preview = payload[:PAYLOAD_LENGTH_TO_LOAD].decode('utf-8', errors='ignore')

    # check both directions (fewer false negatives)
    is_dns = udp.sport == 53 or udp.dport == 53
    is_ntp = udp.sport == 123 or udp.dport == 123
    is_dhcp = (udp.sport in (67, 68)) or (udp.dport in (67, 68))

    # Optional: flag content-based signatures (e.g., DNS query)
    dns_signature = payload[:2] if is_dns else None

    return {
        'Protocol': 'UDP',
        'Source Port': udp.sport,
        'Destination Port': udp.dport,
        'Payload Length': len(payload),
        'Payload Raw': payload_preview,
        'Is DNS': int(is_dns),
        'Is NTP': int(is_ntp),
        'Is DHCP': int(is_dhcp),
        'DNS ID (first 2 bytes)': dns_signature.hex() if dns_signature else None
    }

def parse_icmp(pkt):
    icmp = pkt[ICMP]
    payload = bytes(icmp.payload)
    payload_preview = payload[:PAYLOAD_LENGTH_TO_LOAD].decode('utf-8', errors='ignore')

    return {
        'Protocol': 'ICMP',
        'ICMP Type': icmp.type,                         # 8 = Echo Request, 0 = Echo Reply, etc.
        'ICMP Code': icmp.code,
        'ICMP ID': getattr(icmp, 'id', None),
        'ICMP Seq': getattr(icmp, 'seq', None),
        'Payload Raw': payload_preview
    }

def parse_arp(pkt):
    arp = pkt[ARP]
    return {
        'Protocol': 'ARP',
        'ARP Opcode': arp.op,                           # 1 = request, 2 = reply
        'Target MAC': arp.hwdst,
        'Target IP': arp.pdst,
        'Is ARP Request': int(arp.op == 1),
        'Is ARP Reply': int(arp.op == 2)
    }


def parse_packets(pkt, src_ip, dst_ip):
    record = {
        'Timestamp': datetime.fromtimestamp(float(pkt.time)).strftime('%Y-%m-%d %H:%M:%S.%f'),
        'Timestamp_float': float(pkt.time),
        'Packet Length': len(pkt)
    }
    if Ether in pkt:
        record['Source MAC'] = pkt[Ether].src
        record['Destination MAC'] = pkt[Ether].dst

    if ARP in pkt:
        record.update(parse_arp(pkt))
        record['Direction'] = get_direction(src_ip, dst_ip, pkt[ARP].psrc, pkt[ARP].pdst)

    elif IP in pkt:
        ip = pkt[IP]
        record.update({
            'Source IP': ip.src,
            'Destination IP': ip.dst,
            'TTL': getattr(ip, 'ttl', 64),
            'IP ID': getattr(ip, 'id', 0),
            'Fragment Offset': ip.frag,
            'More Fragments': ip.flags.MF,
            'Direction': get_direction(src_ip, dst_ip, ip.src, ip.dst),
            "IP Proto": getattr(ip, "proto", None),
        })

        if TCP in pkt:
            record.update(parse_tcp(pkt, ip, src_ip, dst_ip))
        elif UDP in pkt:
            record.update(parse_udp(pkt, ip))
        elif ICMP in pkt:
            record.update(parse_icmp(pkt))
    return record

def split_tcp_sessions_df(df, timeout=60.0, orphan_gap=5):
    df = df.sort_values("Timestamp_float").reset_index(drop=True).copy()
    flows = []
    current_flow = []
    teardown_phase = False
    handshake_seen = False
    teardown_FIN_dirs = set()
    last_packet_time = None

    def finalize_flow():
        nonlocal current_flow, flows, teardown_phase, handshake_seen, teardown_FIN_dirs
        if current_flow:
            flows.append(pd.DataFrame(current_flow))
        current_flow = []
        teardown_phase = False
        handshake_seen = False
        teardown_FIN_dirs = set()

    for _, row in df.iterrows():
        flags = row["TCP Flags"]
        ts = row["Timestamp_float"]
        direction = row["Direction"]

        if not current_flow:
            current_flow.append(row)
            if "S" in flags and "A" not in flags:
                handshake_seen = False
            last_packet_time = ts
            continue

        time_gap = ts - last_packet_time if last_packet_time else 0
        last_packet_time = ts

        # Handle timeout (gap) only after teardown
        if time_gap > timeout:
            finalize_flow()

        # Start of a new handshake after a teardown
        if "S" in flags and "A" not in flags and teardown_phase:
            finalize_flow()

        # RST indicates immediate session termination
        if "R" in flags:
            current_flow.append(row)
            if not teardown_phase:
                finalize_flow()
            continue

        # Detect teardown
        if "F" in flags:
            teardown_phase = True
            teardown_FIN_dirs.add(direction)

        # Detect final ACK of 4-way termination
        if teardown_phase and "A" in flags and "F" not in flags and len(teardown_FIN_dirs) == 2:
            current_flow.append(row)
            finalize_flow()
            continue

        current_flow.append(row)

    # Final flush
    if current_flow:
        flows.append(pd.DataFrame(current_flow))

    # Merge orphan flows (too small and no handshake)
    refined_flows = []
    for i, flow in enumerate(flows):
        if (
            len(flow) <= 5 and
            not ((flow["SYN Flag"] == 1).any() and (flow["ACK Flag"] == 1).any())
        ):
            if refined_flows:
                time_diff = flow.iloc[0]["Timestamp_float"] - refined_flows[-1].iloc[-1]["Timestamp_float"]
                if time_diff <= orphan_gap:
                    refined_flows[-1] = pd.concat([refined_flows[-1], flow], ignore_index=True)
                    continue
        refined_flows.append(flow)

    return refined_flows


def get_ip_type(ip_str):
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return "Private" if ip_obj.is_private else "Public"
    except ValueError:
        return "Invalid"
    

def match_timestamps(source_str: str, target_unix_float: float, tz_offset_hours: int = -3) -> bool:
    """
    Compare a source timestamp string (ambiguous format + AM/PM) with a target UNIX float timestamp,
    matching them up to the minute in the specified UTC offset.

    Supports both MM/DD/YYYY and DD/MM/YYYY formats in source_str.

    Args:
        source_str (str): Source timestamp string, e.g., '5/7/2017 11:11'
        target_unix_float (float): Target timestamp as UNIX float, e.g., 1499454801.939003
        tz_offset_hours (int): Timezone offset in hours (default is UTC−03:00)

    Returns:
        bool: True if timestamps match up to the minute; otherwise False
    """
    tz = timezone(timedelta(hours=tz_offset_hours))
    target_dt = datetime.fromtimestamp(target_unix_float, tz=timezone.utc).astimezone(tz)

    formats = ['%m/%d/%Y %I:%M %p', '%d/%m/%Y %I:%M %p']  # U.S. and international formats
    suffixes = ['AM', 'PM']

    for fmt in formats:
        for suffix in suffixes:
            try:
                source_dt = datetime.strptime(source_str + f' {suffix}', fmt).replace(tzinfo=tz)
                if source_dt.strftime('%Y-%m-%d %H:%M') == target_dt.strftime('%Y-%m-%d %H:%M'):
                    return True
            except ValueError:
                continue

    return False