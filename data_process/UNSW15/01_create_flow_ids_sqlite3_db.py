import pandas as pd 
from  datetime import datetime, timedelta
import numpy as np 
import pandas as pd
import sqlite3

import os
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parents[2]))

import config

DATASET = config.UNSW_NB15
DATASET.csv_dir.mkdir(parents=True, exist_ok=True)


df_flow = pd.read_csv(DATASET.public_flow_csv)
df_flow = df_flow[["srcip", "sport", "dstip", "dsport", "proto", "stime", "ltime", "dur", "attack_cat"]]
df_flow.rename(columns={"proto": "protocol_m", "attack_cat":"label"}, inplace=True)
# Calculate the max of ltime and (stime + dur) because they aren't consistent
ltime_calculated = df_flow['stime'] + df_flow['dur']
df_flow['ltime_max'] = np.maximum(df_flow['ltime'], ltime_calculated)
# Convert any hex values to decimal
# Corrected code
for col in ['sport', 'dsport']:
    # Create a working copy of the column to modify.
    port_series = df_flow[col].copy()

    # Identify string values that are hex (e.g., '0x0053').
    # We convert the series to string type to safely use .str methods.
    is_hex_mask = port_series.astype(str).str.startswith('0x', na=False)

    # Convert *only* the hex values to integers.
    if is_hex_mask.any():
        port_series.loc[is_hex_mask] = port_series.loc[is_hex_mask].apply(lambda x: int(x, 16))

    # Coerce all values to numeric, fill any resulting errors/NaNs with 0,
    # and convert the entire column to a memory-efficient integer type.
    df_flow[col] = pd.to_numeric(port_series, errors='coerce').fillna(0).astype('int32')

# Force any remaining non-numeric values to become NaN
d = pd.to_numeric(df_flow.dsport, errors="coerce")
s = pd.to_numeric(df_flow.sport, errors="coerce")
# Convert any NaN ports to 0
d[d.isna()] = 0
s[s.isna()] = 0
# Change df_flow datatypes
df_flow.dsport = d
df_flow.sport = s
# PCAPs for ICMP are all port 0 but flows have other values, so reset all the preprocessed flows to zero
df_flow.loc[df_flow.protocol_m == "icmp", ["sport", "dsport"]] = 0

print(df_flow.shape)

df_flow = df_flow[df_flow['protocol_m'].isin(['udp', 'tcp'])]
df_flow['protocol_m'] = df_flow['protocol_m'].str.upper()

print(df_flow.shape)

df_flow.to_csv(DATASET.flow_ids_csv, index=False)



DB_FILE = str(DATASET.db_path)
TABLE_NAME = "flow_ids"
CSV_FILE = str(DATASET.flow_ids_csv)
CHUNK_SIZE = 1000000  # Adjust based on your available RAM

# Connect to the database
conn = sqlite3.connect(DB_FILE)

# Read the CSV in chunks and append to the database table
print("Starting data ingestion...")
is_first_chunk = True
for chunk in pd.read_csv(CSV_FILE, chunksize=CHUNK_SIZE):
    # Use 'replace' for the first chunk to create the table, 
    # and 'append' for all subsequent chunks.
    if_exists_strategy = 'replace' if is_first_chunk else 'append'
    
    chunk.to_sql(
        TABLE_NAME, 
        conn, 
        if_exists=if_exists_strategy, 
        index=False
    )
    is_first_chunk = False
    print(f"Processed and inserted a chunk of {len(chunk)} rows.")

print("Data ingestion complete.")
conn.close()


conn = sqlite3.connect(DB_FILE)
cursor = conn.cursor()

print("Creating indexes... (This may take some time)")

# Index for the "forward" direction (src -> dst)
index1_sql = f"""
CREATE INDEX IF NOT EXISTS idx_forward_flow
ON {TABLE_NAME} (srcip, dstip, sport, dsport, protocol_m);
"""
cursor.execute(index1_sql)
print("Forward index created.")

# Index for the "backward" direction (dst -> src)
index2_sql = f"""
CREATE INDEX IF NOT EXISTS idx_backward_flow
ON {TABLE_NAME} (dstip, srcip, dsport, sport, protocol_m);
"""
cursor.execute(index2_sql)
print("Backward index created.")

conn.commit()
conn.close()
print("Indexes created successfully. 🚀")

import pandas as pd 
from tqdm import tqdm
import pickle

label_df = pd.read_csv(DATASET.public_flow_csv)

print(label_df.columns)

df_flow = label_df.copy()
df_flow.columns = [col.strip() for col in df_flow.columns]
df_flow = df_flow[['srcip', 'sport', 'dstip', 'dsport', 'proto']]
df_flow.rename(columns={"proto": "protocol_m"}, inplace=True, )
df_flow = df_flow[df_flow['protocol_m'].isin(['udp', 'tcp'])]


out_path = DATASET.unique_keys_path
# Drop duplicates in place
df_flow.drop_duplicates(inplace=True)

proto_col = "protocol_m" if "protocol_m" in df_flow.columns else "protocol"

# keep only the columns needed for the key
cols = ["srcip", "sport", "dstip", "dsport", proto_col]
key_df = df_flow.dropna(subset=cols).rename(columns={proto_col: "protocol"})

# Build the set with a progress bar
unique_keys = set()
for row in tqdm(key_df.itertuples(index=False, name=None), total=len(key_df), desc="Building unique keys"):
    unique_keys.add(row)

# Save to pickle
with open(out_path, "wb") as f:
    pickle.dump(unique_keys, f, protocol=pickle.HIGHEST_PROTOCOL)

print(f"Saved {len(unique_keys)} unique keys to {out_path}")