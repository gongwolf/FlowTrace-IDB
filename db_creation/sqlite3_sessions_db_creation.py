import os
import sqlite3
import pickle
import sys
from scapy.all import PcapReader, IP, TCP, UDP, ICMP, ARP
from tqdm import tqdm
import argparse
from pathlib import Path
import time

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import config

# import zlib

def get_session_key(pkt):
    if ARP in pkt:
        arp = pkt[ARP]
        return f"ARP-{arp.psrc}-{arp.pdst}", "ARP", arp.psrc, None, arp.pdst, None

    elif IP in pkt:
        ip = pkt[IP]

        if TCP in pkt:
            tcp = pkt[TCP]
            fwd = (ip.src, tcp.sport, ip.dst, tcp.dport)
            rev = (ip.dst, tcp.dport, ip.src, tcp.sport)
            session = min(fwd, rev)
            return f"TCP-{session[0]}:{session[1]}-{session[2]}:{session[3]}", "TCP", *session

        elif UDP in pkt:
            udp = pkt[UDP]
            fwd = (ip.src, udp.sport, ip.dst, udp.dport)
            rev = (ip.dst, udp.dport, ip.src, udp.sport)
            session = min(fwd, rev)
            return f"UDP-{session[0]}:{session[1]}-{session[2]}:{session[3]}", "UDP", *session

        elif ICMP in pkt:
            return f"ICMP-{ip.src}-{ip.dst}", "ICMP", ip.src, None, ip.dst, None

    return None, None, None, None, None, None

def create_table(conn):
    with conn:
        conn.execute('''
        CREATE TABLE IF NOT EXISTS sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_key TEXT UNIQUE,
            proto TEXT,
            src_ip TEXT,
            src_port INTEGER,
            dst_ip TEXT,
            dst_port INTEGER,
            packet_data BLOB
        )
        ''')

def count_sessions(conn):
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM sessions")
    return cur.fetchone()[0]

import time
from collections import defaultdict
from tqdm import tqdm
import zlib
import pickle

def process_pcap(pcap_path, conn):
    tqdm.write(f"\n📄 Processing: {os.path.basename(pcap_path)}")
    before = count_sessions(conn)
    count = 0
    start_time = time.time()

    session_cache = defaultdict(list)

    # Step 1: Read all packets and group into sessions (in-memory)
    with PcapReader(pcap_path) as pcap:
        with tqdm(desc="Reading PCAP", unit="pkt", leave=False) as pbar:
            for pkt in pcap:
                count += 1
                try:
                    session_key, proto, src_ip, src_port, dst_ip, dst_port = get_session_key(pkt)
                    if session_key is None:
                        continue
                    session_cache[session_key].append((proto, src_ip, src_port, dst_ip, dst_port, pkt))
                except Exception as e:
                    tqdm.write(f"⚠️ Skipped packet: {e}")
                pbar.update(1)

    tqdm.write(f"🧠 Caching complete. Flushing {len(session_cache)} sessions to DB...")

    # Step 2: Write/update sessions in the DB
    conn.execute("BEGIN")
    for session_key, packet_list in tqdm(session_cache.items(), desc="Flushing to DB", leave=False):
        proto, src_ip, src_port, dst_ip, dst_port, _ = packet_list[0]
        new_packets = [pkt for (_, _, _, _, _, pkt) in packet_list]

        cur = conn.cursor()
        cur.execute("SELECT packet_data FROM sessions WHERE session_key = ?", (session_key,))
        row = cur.fetchone()

        if row:
            try:
                existing_packets = pickle.loads(zlib.decompress(row[0]))
            except Exception as e:
                tqdm.write(f"⚠️ Failed to decompress {session_key}: {e}")
                existing_packets = []
            existing_packets.extend(new_packets)
            compressed = zlib.compress(pickle.dumps(existing_packets))
            cur.execute("UPDATE sessions SET packet_data = ? WHERE session_key = ?", (compressed, session_key))
        else:
            compressed = zlib.compress(pickle.dumps(new_packets))
            cur.execute('''
                INSERT INTO sessions (session_key, proto, src_ip, src_port, dst_ip, dst_port, packet_data)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (session_key, proto, src_ip, src_port, dst_ip, dst_port, compressed))

    conn.commit()

    # Step 3: Report stats
    after = count_sessions(conn)
    added = after - before
    duration = time.time() - start_time
    rate = count / duration if duration > 0 else 0

    tqdm.write(f"✅ {count} packets processed in {duration:.2f}s → {rate:.2f} pkt/s")
    tqdm.write(f"📊 Sessions before: {before}, after: {after}, added: {added}")




def find_all_files(folder_path):
    """Every file under `folder_path`, recursively, in stable order."""
    return sorted(str(file) for file in Path(folder_path).rglob('*') if file.is_file())

def main(dataset, db_path=None, pcap_dir=None):
    """Build the `sessions` table for one dataset from its raw PCAP traces.

    `dataset` accepts any name or alias known to config.py (CICIDS2017,
    UNSW-NB15, CICDDoS2019). Paths default to the configured layout and can be
    overridden per run with --pcap-dir / --db-path.
    """
    dataset_paths = config.get_dataset(dataset)
    pcap_dir = Path(pcap_dir) if pcap_dir else dataset_paths.pcap_dir
    db_path = str(db_path) if db_path else str(dataset_paths.db_path)

    if not pcap_dir.is_dir():
        raise FileNotFoundError(
            f"PCAP directory not found: {pcap_dir}. Point --pcap-dir at the raw "
            f"captures, or set the matching FLOWTRACE_* environment variable."
        )

    # UNSW-NB15 keeps its captures in per-day subdirectories, so recurse for all
    # datasets rather than listing individual capture files.
    pcap_paths = find_all_files(pcap_dir)
    if not pcap_paths:
        raise FileNotFoundError(f"No capture files found under {pcap_dir}")
    print(f"📁 {len(pcap_paths)} capture files under {pcap_dir}")

    print(f"🗃️ Using SQLite database: {db_path}")
    os.makedirs(os.path.dirname(db_path), exist_ok=True)

    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA synchronous = NORMAL")   # Faster but safe
    conn.execute("PRAGMA journal_mode = DELETE")  # Use DELETE since no concurrency
    
    create_table(conn)

    for pcap_path in tqdm(pcap_paths, desc="Processing PCAP files"):
        try:
            process_pcap(pcap_path, conn)
            conn.commit()
        except Exception as err:
            print(f"❌ Failed to process {pcap_path}: {err}")
    conn.close()

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Group packets from raw PCAPs into bidirectional sessions and store them in SQLite."
    )
    parser.add_argument(
        "--dataset", required=True, help="Dataset name: CICIDS2017, UNSW-NB15, or CICDDoS2019"
    )
    parser.add_argument(
        "--db-path", help="SQLite DB file to write (default: the configured path for --dataset)"
    )
    parser.add_argument(
        "--pcap-dir", help="Directory of raw PCAPs (default: the configured path for --dataset)"
    )
    args = parser.parse_args()

    main(args.dataset, args.db_path, args.pcap_dir)
