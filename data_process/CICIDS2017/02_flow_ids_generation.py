import pandas as pd 
from  datetime import datetime, timedelta

import os
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parents[2]))

import config

DATASET = config.CICIDS2017
DATASET.csv_dir.mkdir(parents=True, exist_ok=True)


df_flow = pd.read_csv(DATASET.public_flow_csv)
df_flow = df_flow[["Timestamp","Flow Duration",'Total Fwd Packets', 'Total Backward Packets', "Source IP","Source Port","Destination IP","Destination Port", "Protocol","Label"]]
df_flow.rename(columns={"Timestamp": "stime", "Flow Duration": "duration","Source IP": "srcip", "Source Port": "sport", "Destination IP": "dstip","Destination Port": "dsport","Protocol": "protocol_m","Label": "label",}, inplace=True, )


print(df_flow.head())


# Determine time offset based on timestamp precision
df_flow.loc[df_flow.stime.str.count(":") == 1, "offset"] = 60
df_flow.loc[df_flow.stime.str.count(":") == 2, "offset"] = 1
df_flow["stime"] = df_flow["stime"].apply(
    lambda x: (datetime.strptime(x + " -0300", "%d/%m/%Y %H:%M %z"))
    if x.count(":") == 1
    else (datetime.strptime(x + " -0300", "%d/%m/%Y %H:%M:%S %z"))
)
# Timestamps are listed 3/7/2017 2:55, without AM/PM indicators, so any time between 1 and 7 AM ADT (4 and 11 AM UTC) are actually PM
# Datetime was instantiated with timezone info, so .hour is already in the -0300 timezone
# Fix AM/PM ambiguity by adding 12 hours to times between 1 AM and 7 AM
df_flow["stime"] = df_flow["stime"].apply(
    lambda x: int((x + timedelta(hours=12)).timestamp()) if (x.hour >= 1) & (x.hour <= 7) else int(x.timestamp())
)
df_flow = df_flow.sort_values(by="stime")
df_flow["protocol_m"] = df_flow["protocol_m"].astype(str)
df_flow.rename(columns={"stime": "stime_flow"}, inplace=True)

df_flow.to_csv(DATASET.flow_ids_csv, index=False)

import pandas as pd
import sqlite3

DB_FILE = str(DATASET.db_path)
TABLE_NAME = "flow_ids"
CSV_FILE = str(DATASET.flow_ids_csv)
CHUNK_SIZE = 1000000  # Adjust based on your available RAM

# Connect to the database
conn = sqlite3.connect(DB_FILE)

# Read the CSV in chunks and append to the database table
# Ingest flow IDs into SQLite database in chunks to manage memory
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

label_csv = DATASET.public_flow_csv
label_df = pd.read_csv(label_csv, low_memory=False)

df_flow = label_df.copy()
df_flow.columns = [col.strip() for col in df_flow.columns]
df_flow = df_flow[["Source IP","Source Port","Destination IP","Destination Port", "Protocol"]]
df_flow.rename(columns={"Source IP": "srcip", "Source Port": "sport", "Destination IP": "dstip","Destination Port": "dsport","Protocol": "protocol_m"}, inplace=True, )


out_path = DATASET.unique_keys_path
# Drop duplicates in place
df_flow.drop_duplicates(inplace=True)

# Determine protocol column name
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