import pandas as pd 
from tqdm import tqdm
import pickle
from datetime import datetime, timedelta

import os
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parents[2]))

import config

DATASET = config.CICDDOS2019
DATASET.csv_dir.mkdir(parents=True, exist_ok=True)



label_csv = DATASET.public_flow_csv

label_df = pd.read_csv(label_csv, low_memory=False)


#########################################################################
######## Flow IDs data 
#########################################################################

df_flow = label_df.copy()
df_flow.columns = [col.strip() for col in df_flow.columns]
df_flow = df_flow[["Timestamp","Flow Duration",'Total Fwd Packets', 'Total Backward Packets', "Source IP","Source Port","Destination IP","Destination Port", "Protocol","Label"]]
df_flow.rename(columns={"Timestamp": "stime", "Flow Duration": "duration","Source IP": "srcip", "Source Port": "sport", "Destination IP": "dstip","Destination Port": "dsport","Protocol": "protocol_m","Label": "label",}, inplace=True)

print("RENAME COLUMNS ..................")

# Calculate time offset based on timestamp precision (minutes vs seconds)
df_flow.loc[df_flow.stime.str.count(":") == 1, "offset"] = 60
df_flow.loc[df_flow.stime.str.count(":") == 2, "offset"] = 1

print("OFFSET CALCULATION ..................")

stime_obj = pd.to_datetime(df_flow['stime'])
stime_aware = stime_obj.dt.tz_localize('Etc/GMT-3')
# Convert to UTC assuming original time was GMT-3
df_flow['stime_utc_n_3'] = stime_aware.dt.tz_convert('UTC')

print("stime_utc_n_3 CALCULATION ..................")


stime_aware_1 = stime_obj.dt.tz_localize('Etc/GMT+4')
# Convert to UTC assuming original time was GMT+4 and calculate timestamp
df_flow['stime_utc_p_4'] = stime_aware_1.dt.tz_convert('UTC')
df_flow['stime_utc_p_4_ts'] = (df_flow['stime_utc_p_4'].astype('int64') // 10**9)

print("stime_utc_p_4 and stime_utc_p_4_ts CALCULATION ..................")


df_flow = df_flow.sort_values(by="stime")
df_flow["protocol_m"] = df_flow["protocol_m"].astype(str)
df_flow.rename(columns={"stime": "stime_flow"}, inplace=True)

print("SORTING, protocol_m and rename stime ..................")


df_flow.to_csv(DATASET.flow_ids_csv, index=False)


#########################################################################
######## Unique Key data
#########################################################################
out_path = DATASET.unique_keys_path
# Drop duplicates in place
df_flow.drop_duplicates(inplace=True)
# Determine protocol column name
proto_col = "protocol_m" if "protocol_m" in df_flow.columns else "protocol"

# Keep only the columns needed for the unique flow key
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