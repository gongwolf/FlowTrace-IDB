import pickle
import logging
from datetime import datetime
from typing import List, Union
import sqlite3
import zlib
import sys
import math
from pathlib import Path  # --- OPTIMIZATION: Use pathlib for cleaner path management.

import pandas as pd
import numpy as np  # --- OPTIMIZATION: Import numpy for searchsorted.
from tqdm import tqdm
import random

# ==============================================================================
# Setup and Configuration
# ==============================================================================

# --- Resolve every path through config.py (see FLOWTRACE_* environment variables)
sys.path.append(str(Path(__file__).resolve().parents[2]))

import config

DATASET = config.CICDDOS2019
BASE_PATH = DATASET.csv_dir
OUT_PATH = DATASET.packets_dir
LOG_PATH = config.LOGS_DIR
DB_PATH = DATASET.db_path
TCP_OUT = DATASET.pkl_path("tcp")
UDP_OUT = DATASET.pkl_path("udp")

# --- Ensure output and log directories exist
OUT_PATH.mkdir(parents=True, exist_ok=True)
LOG_PATH.mkdir(parents=True, exist_ok=True)

from utils.packet_tools import split_tcp_sessions_df, parse_packets

# --- Setup Logging
logging.basicConfig(
    filename=LOG_PATH / 'pcap_cicddo2019_labeling_errors.log',
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger(__name__)


# ==============================================================================
# Data Loading
# ==============================================================================

logger.info("Loading unique keys...")
with open(BASE_PATH / "unique_keys.pkl", "rb") as f:
    unique_keys = pickle.load(f)
logger.info(f"Loaded {len(unique_keys)} unique keys.")

logger.info("Loading flow IDs CSV...")
df_flow = pd.read_csv(BASE_PATH / "flow_ids.csv")
logger.info(f"Flow DataFrame shape: {df_flow.shape}")
logger.info(df_flow.head())


# ==============================================================================
# Helper Function Definition
# ==============================================================================

def query_flows(srcip, sport, dstip, dsport, protocol, con):
    """
    Queries the SQLite database using a pre-existing connection object.
    """
    # Query flow_ids table for matching flow metadata (bidirectional match)
    TABLE_NAME = "flow_ids"
    query = f"""
    SELECT * FROM {TABLE_NAME}
    WHERE
        (
            (srcip = ? AND dstip = ? AND sport = ? AND dsport = ?) OR
            (srcip = ? AND dstip = ? AND sport = ? AND dsport = ?)
        )
    AND CAST(protocol_m AS INTEGER) = ?
    """
    params = (
        srcip, dstip, sport, dsport,  # Forward direction
        dstip, srcip, dsport, sport,  # Backward direction
        protocol
    )
    
    # We no longer need the 'with' statement here, as the connection is managed outside.
    df_selected_flow = pd.read_sql_query(query, con, params=params)
    
    if not df_selected_flow.empty:
        df_selected_flow = df_selected_flow.copy()
        # df_selected_flow['Timestamp'] = pd.to_datetime(df_selected_flow['stime_flow'], unit='s')
        
    return df_selected_flow

def get_session_details(db_key: str, cur):
    """
    Fetches session details from the database using a secure parameterized query.
    """
    try:
        sql = "SELECT * FROM sessions WHERE session_key = ?;"
        cur.execute(sql, (db_key,))
        return cur.fetchall()
    except (sqlite3.Error, AttributeError) as e:
        # --- ADDITION: Catch database-specific errors ---
        logger.info(f"Database error while fetching key '{db_key}': {e}")
        logger.info(f"Object Type of CUR", cur, type(cur))
        # --- ADDITION: Return an empty list to allow the script to continue ---
        return []

def write_to_disk(tcp_results: List[pd.DataFrame], udp_results: List[pd.DataFrame]):
    """Appends lists of DataFrames to their respective pickle files."""
    if not tcp_results and not udp_results:
        print("No new results to write.")
        return

    # Note: Appending to a pickle file ('ab') creates a stream of pickled objects.
    # To read this file back, you must load objects in a loop until EOFError.
    if tcp_results:
        tcp_out = TCP_OUT
        with open(tcp_out, "ab") as f:
            pickle.dump(tcp_results, f, protocol=pickle.HIGHEST_PROTOCOL)
        print(f"Appended {len(tcp_results)} TCP flows to {tcp_out}")

    if udp_results:
        udp_out = UDP_OUT
        with open(udp_out, "ab") as f:
            pickle.dump(udp_results, f, protocol=pickle.HIGHEST_PROTOCOL)
        print(f"Appended {len(udp_results)} UDP flows to {udp_out}")

def display_tcp_flows(data: Union[pd.DataFrame, List[pd.DataFrame]]) -> None:
    # Normalize to a list of DataFrames
    dfs = data if isinstance(data, list) else [data]

    for i, df in enumerate(dfs):
        if not isinstance(df, pd.DataFrame):
            logger.warning(f"flow {i}: skipped (not a DataFrame)")
            continue

        logger.info(f"flow {i}:")

        if df.empty:
            logger.info("(empty)")
            logger.info("-------------------------------")
            continue

        # Vectorized JSON export; emits one JSON object per line
        # ISO dates keep things human-readable; adjust if you prefer epoch
        json_lines = df.to_json(orient="records", lines=True, date_format="iso")

        # Stream to logger without building large intermediate lists
        for line in json_lines.splitlines():
            logger.info(line)

        logger.info("-------------------------------")


# ==============================================================================
# Database Connection
# ==============================================================================
logger.info("Connecting to SQLite database in read-only mode...")
try:
    # Use f-string for path, but keep query parameters separate
    conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True)
    # --- OPTIMIZATION: PRAGMA settings for faster read-only access
    conn.execute("PRAGMA query_only=ON;")
    conn.execute("PRAGMA journal_mode=OFF;")
    conn.execute("PRAGMA synchronous=OFF;")
    conn.execute("PRAGMA temp_store=MEMORY;")
    conn.execute("PRAGMA cache_size=-200000;") # Use 200MB for cache
    cur = conn.cursor()
    logger.info("Database connection successful.")
except sqlite3.Error as e:
    logger.info(f"Database error: {e}")
    sys.exit(1)


# ==============================================================================
# Main Processing Logic
# ==============================================================================
NUM_PER_ATTACK = 100_000
# NUM_PER_ATTACK = 20_000

tcp_results_df = []
udp_results_df = []
attack_num_records = {}
key_list = list(unique_keys)
random.shuffle(key_list)


# Iterate through unique flow keys to process sessions
for idx, key in tqdm(enumerate(key_list), total=len(key_list), desc="Processing Sessions"):
    if idx%2000==0 and idx!=0:
        write_to_disk(tcp_results_df, udp_results_df)
        tcp_results_df.clear()
        udp_results_df.clear()
        print(attack_num_records)
        logger.info(attack_num_records)

    srcip, sport, dstip, dsport, protocol = key[0], int(key[1]), key[2], int(key[3]), int(key[4])

    # Retrieve flow metadata for this key
    df_selected_flow = query_flows(srcip, sport, dstip, dsport, protocol, conn)

    if df_selected_flow.empty:
        continue

    # --- Check if we should skip this key based on quotas
    labels_present = df_selected_flow["label"].str.lower().dropna().unique()
    if not any(labels_present):
        continue
    
    # --- OPTIMIZATION: Simplified quota check. Skip if all labels for this key are already at their quota.
    if all(attack_num_records.get(lbl, 0) >= NUM_PER_ATTACK for lbl in labels_present):
        continue

    # --- Normalize flow key and query database
    fwd_key = (srcip, sport, dstip, dsport, protocol)
    rev_key = (dstip, dsport, srcip, sport, protocol)
    normalized_key = min(fwd_key, rev_key)
    p_str = "TCP" if protocol == 6 else "UDP"
    # Construct database key for session retrieval
    db_key = f"{p_str}-{normalized_key[0]}:{normalized_key[1]}-{normalized_key[2]}:{normalized_key[3]}"
    
    rows = get_session_details(db_key=db_key, cur=cur)
    if len(rows) != 1:
        continue
    
    # --- Load, decompress, and parse packet data
    try:
        loaded_packets = pickle.loads(zlib.decompress(rows[0][7]))
        records = [parse_packets(p, normalized_key[0], normalized_key[2]) for p in loaded_packets]
        pcap_df = pd.DataFrame(records)
        pcap_df['Timestamp_float'] = pd.to_numeric(pcap_df['Timestamp_float'], errors='coerce')
        pcap_df = pcap_df.sort_values(by='Timestamp_float').reset_index(drop=True)
    except (zlib.error, pickle.UnpicklingError, KeyError) as e:
        logger.error(f"Failed to process packets for key {db_key}: {e}")
        continue

    # --- Protocol-specific labeling logic
    if p_str == "TCP":
        # Split TCP sessions into individual flows
        tcp_sessions_df = split_tcp_sessions_df(pcap_df)

        for pcap_flow_df in tcp_sessions_df:
            s_time_pcap = pcap_flow_df["Timestamp_float"].min()
            l_time_pcap = pcap_flow_df["Timestamp_float"].max()
            n = len(pcap_flow_df)

            label_str = ""
            discard_flow = False
            error_df = None


            # Match PCAP flow with labeled flow metadata based on time window
            for _, labeled_flow in df_selected_flow.iterrows():
                if labeled_flow['offset'] == 1.0:
                    s_time_pcap = math.floor(s_time_pcap)
                    l_time_pcap = math.ceil(l_time_pcap)-0.05
                elif labeled_flow['offset'] == 60.0:
                    s_time_pcap = math.floor(s_time_pcap/60)*60
                    l_time_pcap = math.ceil(l_time_pcap/60)*60-1


                # Check if PCAP flow time is within the labeled flow time window (using UTC+4 timestamp)
                if s_time_pcap <= labeled_flow['stime_utc_p_4_ts'] and l_time_pcap >= labeled_flow['stime_utc_p_4_ts']:
                    if label_str == "" or labeled_flow['label'].lower()==label_str:
                        label_str = labeled_flow['label'].lower()
                    else:
                        discard_flow = True
                        error_df = pcap_flow_df
                        break
            
            if discard_flow:
                logger.info("==========================================START==============================================================")
                display_tcp_flows(error_df)  # still prints flows to stdout unless you change it too
                logger.info("[Flow Information]: %s %s %s", s_time_pcap, l_time_pcap, n)
                logger.info("[discard_flow]: stime_utc_p_4_ts=%s offset=%s s_time_pcap=%s l_time_pcap=%s in_range=%s", labeled_flow['stime_utc_p_4_ts'], labeled_flow['offset'], s_time_pcap, l_time_pcap, s_time_pcap <= labeled_flow['stime_utc_p_4_ts'] <= l_time_pcap)
                logger.info("\n%s", df_selected_flow.to_string())
                logger.info("========================================== END ==============================================================\n")
                # print(df_selected_flow)
            else:
                if label_str!= "":
                    pcap_flow_df = pcap_flow_df.copy()
                    pcap_flow_df.loc[:, 'label'] = label_str
                    pcap_flow_df["transport"] = p_str
                    tcp_results_df.append(pcap_flow_df)

                    cur_num = attack_num_records.get(label_str, 0)
                    if cur_num < NUM_PER_ATTACK:
                        attack_num_records[label_str] = cur_num + 1

    elif p_str == "UDP":
        # For UDP, check for mixed labels in the same flow key group
        key_cols = df_selected_flow.columns.difference(['label'])
        mixed = df_selected_flow.groupby(list(key_cols))['label'].transform('nunique') > 1
        if mixed.any():  # True if any group has multiple labels
            logger.info("Mixed labels found for these keys:\n%s", df_selected_flow.loc[mixed, key_cols].drop_duplicates().to_string())
            
        df_selected_flow = df_selected_flow[~mixed].reset_index(drop=True)
        # print(df_selected_flow.head())
        # print(df_selected_flow.columns)
        for _, upd_flow in df_selected_flow.iterrows():
            stime, duration, num_fwd_p, num_bck_p, srcip, sport, dstip, dsport, protocol, label, offset, stime_utc_n_3, stime_utc_p_4, stime_utc_p_4_ts  = upd_flow
            label_str = label.lower()
            s_time_udp = stime_utc_p_4_ts- offset
            l_time_udp = stime_utc_p_4_ts + offset + (duration / 1e6)
            
            # Filter packets that fall within the time window of the labeled flow
            filtered_df = pcap_df[(stime_utc_p_4_ts- offset <= pcap_df["Timestamp_float"] ) & (pcap_df["Timestamp_float"] <= stime_utc_p_4_ts + offset + (duration / 1e6))].copy()  # <-- copy()

            if label_str!= "" and filtered_df.shape[0]!=0:
                filtered_df.loc[:, 'label'] = label_str
                filtered_df["transport"] = p_str
                udp_results_df.append(filtered_df)

                cur_num = attack_num_records.get(label_str, 0)
                if cur_num < NUM_PER_ATTACK:
                    attack_num_records[label_str] = cur_num + 1
        # sys.exit()