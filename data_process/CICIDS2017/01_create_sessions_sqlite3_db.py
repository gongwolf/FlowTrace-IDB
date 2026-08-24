from pathlib import Path
import os
import sqlite3
import pickle
from scapy.all import PcapReader, IP, TCP, UDP, ICMP, ARP
from tqdm import tqdm
import argparse
from pathlib import Path
import time
import zlib
import time
from collections import defaultdict
from tqdm import tqdm
import zlib
import pickle
import sys

sys.path.append(str(Path(__file__).resolve().parents[2]))

import config

DATASET = config.CICIDS2017

# CICIDS2017 sessions were split out of the raw PCAPs ahead of time, one pickle
# per session, under <session_pkl_dir>/TCP and <session_pkl_dir>/UDP.
folders_to_search = [
    DATASET.session_pkl_dir / 'TCP',
    DATASET.session_pkl_dir / 'UDP',
]

# Use a nested list comprehension to find all .pkl files in the specified folders
# It checks if each folder exists before searching inside it.
pcap_file_list = [
    filename.name 
    for folder in folders_to_search 
    if folder.is_dir() 
    for filename in folder.glob('*.pkl')
]


print(len(pcap_file_list), pcap_file_list[:5])


BASE_DIR = str(DATASET.session_pkl_dir)
db_path = str(DATASET.db_path)
batch_size=10000

print(f"🗃️ Using SQLite database: {db_path}")
os.makedirs(os.path.dirname(db_path), exist_ok=True)

with sqlite3.connect(db_path) as conn:
    cur = conn.cursor()
    
    # PRAGMA settings for performance
    conn.execute("PRAGMA synchronous = NORMAL") # Faster but safe
    conn.execute("PRAGMA journal_mode = DELETE") # Use DELETE since no concurrency
    cur.execute("PRAGMA cache_size = -2000000;") # ~200MB cache
    # Create table if it doesn't exist
    cur.execute('''
        -- Table to store session data with compressed packet payloads
        CREATE TABLE IF NOT EXISTS sessions (
            id INTEGER PRIMARY KEY,
            session_key TEXT UNIQUE,
            proto TEXT,
            src_ip TEXT,
            src_port INTEGER,
            dst_ip TEXT,
            dst_port INTEGER,
            packet_data BLOB
        )''')
    batch_data = []
    for fname in tqdm(pcap_file_list, desc="Processing files"):
        try:
            # 1. More efficient and readable parsing
            prot_str = "TCP" if fname.endswith("6.pkl") else "UDP"
            
            # Use pathlib for clean path handling
            file_path = Path(BASE_DIR) / prot_str / fname
            
            # Parse filename components once
            parts = fname.replace(".pkl", "").split('-')
            src_part = parts[0].split('_')
            dst_part = parts[2].split('_')
            src_ip, src_port = src_part[0], int(src_part[1])
            dst_ip, dst_port = dst_part[0], int(dst_part[1]) 
            # Construct unique session key
            session_key = f"{prot_str}-{src_ip}:{src_port}-{dst_ip}:{dst_port}"
            # 2. Read, serialize, and compress data
            with open(file_path, 'rb') as f:
                loaded_packets = pickle.load(f)
            
            # Compress pickled packet data to save space in SQLite
            compressed_data = zlib.compress(pickle.dumps(loaded_packets))
            # 3. Add data to the batch instead of inserting immediately
            batch_data.append(
                (session_key, prot_str, src_ip, src_port, dst_ip, dst_port, compressed_data)
            )
            # 4. Insert the batch when it's full
            if len(batch_data) >= batch_size:
                cur.executemany('''
                    INSERT OR IGNORE INTO sessions (session_key, proto, src_ip, src_port, dst_ip, dst_port, packet_data)
                    VALUES (?, ?, ?, ?, ?, ?, ?)''', batch_data)
                conn.commit() # Commit the transaction
                batch_data = [] # Reset the batch
        except FileNotFoundError:
            print(f"\nWarning: File not found, skipping: {file_path}")
            continue
        except Exception as e:
            print(f"\nAn error occurred with file {fname}: {e}")
            continue
    
    # 5. Insert any remaining records after the loop
    if batch_data:
        cur.executemany('''
            INSERT OR IGNORE INTO sessions (session_key, proto, src_ip, src_port, dst_ip, dst_port, packet_data)
            VALUES (?, ?, ?, ?, ?, ?, ?)''', batch_data)
        conn.commit()
        
print("✅ Processing complete.")

conn.close