import argparse
import logging
import math
import pickle
import random
import sqlite3
import sys
import zlib
from pathlib import Path
from typing import List, Union, Dict, Any

import pandas as pd
from tqdm import tqdm

# --- Resolve every path through config.py (see FLOWTRACE_* environment variables)
sys.path.append(str(Path(__file__).resolve().parents[1]))

import config
from utils.packet_tools import split_tcp_sessions_df, parse_packets

# ==============================================================================
# Configuration Classes
# ==============================================================================

class DatasetConfig:
    """Per-dataset matching rules, with all paths resolved through config.py."""

    def __init__(self, name, num_per_attack):
        paths = config.get_dataset(name)
        self.name = name
        self.paths = paths
        self.base_path = paths.root
        self.csv_path = paths.csv_dir
        self.out_path = paths.packets_dir
        self.db_path = paths.db_path
        self.log_path = config.LOGS_DIR
        self.tcp_out = paths.pkl_path("tcp")
        self.udp_out = paths.pkl_path("udp")
        self.num_per_attack = num_per_attack

        # Ensure directories exist
        self.out_path.mkdir(parents=True, exist_ok=True)
        self.log_path.mkdir(parents=True, exist_ok=True)

    def get_sql_query(self, table_name="flow_ids"):
        """Returns the SQL query for flow matching."""
        raise NotImplementedError

    def normalize_key(self, key):
        """Normalizes the unique key from pickle to (src, sport, dst, dsport, protocol)."""
        # Default: key is (src, sport, dst, dsport, protocol_int)
        return key[0], int(key[1]), key[2], int(key[3]), int(key[4])

    def match_tcp(self, pcap_flow_df, labeled_flow_row) -> bool:
        """Returns True if the PCAP flow matches the labeled flow metadata."""
        raise NotImplementedError

    def match_udp(self, pcap_df, labeled_flow_row) -> pd.DataFrame:
        """Returns the filtered DataFrame for UDP packets matching the label."""
        raise NotImplementedError


class CICIDS2017Config(DatasetConfig):
    def __init__(self):
        super().__init__(
            name="CICIDS2017",
            num_per_attack=20_000
        )

    def get_sql_query(self, table_name="flow_ids"):
        return f"""
        SELECT * FROM {table_name}
        WHERE ((srcip = ? AND dstip = ? AND sport = ? AND dsport = ?) OR
               (srcip = ? AND dstip = ? AND sport = ? AND dsport = ?))
        AND CAST(protocol_m AS INTEGER) = ?
        """

    def match_tcp(self, pcap_flow_df, row):
        s_time_pcap = pcap_flow_df["Timestamp_float"].min()
        l_time_pcap = pcap_flow_df["Timestamp_float"].max()

        if row['offset'] == 1.0:
            s_time_pcap = math.floor(s_time_pcap)
            l_time_pcap = math.ceil(l_time_pcap) - 0.05
        elif row['offset'] == 60.0:
            s_time_pcap = math.floor(s_time_pcap / 60) * 60
            l_time_pcap = math.ceil(l_time_pcap / 60) * 60 - 1

        target = row['stime_flow']
        return s_time_pcap <= target and l_time_pcap >= target

    def match_udp(self, pcap_df, row):
        stime = row['stime_flow']
        offset = row['offset']
        duration = row['duration']
        start_win = stime - offset
        end_win = stime + offset + (duration / 1e6)
        return pcap_df[(start_win <= pcap_df["Timestamp_float"]) & (pcap_df["Timestamp_float"] <= end_win)].copy()


class CICDDOS2019Config(DatasetConfig):
    def __init__(self):
        super().__init__(
            name="CICDDOS2019",
            num_per_attack=100_000
        )

    def get_sql_query(self, table_name="flow_ids"):
        # Same query structure as CICIDS2017
        return f"""
        SELECT * FROM {table_name}
        WHERE ((srcip = ? AND dstip = ? AND sport = ? AND dsport = ?) OR
               (srcip = ? AND dstip = ? AND sport = ? AND dsport = ?))
        AND CAST(protocol_m AS INTEGER) = ?
        """

    def match_tcp(self, pcap_flow_df, row):
        s_time_pcap = pcap_flow_df["Timestamp_float"].min()
        l_time_pcap = pcap_flow_df["Timestamp_float"].max()

        if row['offset'] == 1.0:
            s_time_pcap = math.floor(s_time_pcap)
            l_time_pcap = math.ceil(l_time_pcap) - 0.05
        elif row['offset'] == 60.0:
            s_time_pcap = math.floor(s_time_pcap / 60) * 60
            l_time_pcap = math.ceil(l_time_pcap / 60) * 60 - 1

        target = row['stime_utc_p_4_ts']
        return s_time_pcap <= target and l_time_pcap >= target

    def match_udp(self, pcap_df, row):
        stime = row['stime_utc_p_4_ts']
        offset = row['offset']
        duration = row['duration']
        start_win = stime - offset
        end_win = stime + offset + (duration / 1e6)
        return pcap_df[(start_win <= pcap_df["Timestamp_float"]) & (pcap_df["Timestamp_float"] <= end_win)].copy()


class UNSWConfig(DatasetConfig):
    def __init__(self):
        super().__init__(
            name="UNSW",
            num_per_attack=20_000
        )

    def get_sql_query(self, table_name="flow_ids"):
        # UNSW uses string protocol in DB without casting
        return f"""
        SELECT * FROM {table_name}
        WHERE ((srcip = ? AND dstip = ? AND sport = ? AND dsport = ?) OR
               (srcip = ? AND dstip = ? AND sport = ? AND dsport = ?))
        AND protocol_m = ?
        """

    def normalize_key(self, key):
        # UNSW keys have string protocol: (src, sport, dst, dsport, "TCP"/"UDP")
        return key[0], int(key[1]), key[2], int(key[3]), str(key[4]).upper()

    def match_tcp(self, pcap_flow_df, row):
        s_time_pcap = math.floor(pcap_flow_df["Timestamp_float"].min()) - 1
        l_time_pcap = math.ceil(pcap_flow_df["Timestamp_float"].max()) + 1
        # Logic: PCAP interval must strictly contain the labeled interval
        # Note: ltime_max is pre-calculated as max(ltime, stime + dur)
        return s_time_pcap <= row['stime'] and l_time_pcap >= row['ltime_max']

    def match_udp(self, pcap_df, row):
        stime = row['stime']
        ltime_max = row['ltime_max']
        return pcap_df[(stime - 1 <= pcap_df["Timestamp_float"]) & (pcap_df["Timestamp_float"] <= ltime_max + 1)].copy()


# ==============================================================================
# Main Logic
# ==============================================================================

def get_session_details(db_key: str, cur, logger):
    try:
        sql = "SELECT * FROM sessions WHERE session_key = ?;"
        cur.execute(sql, (db_key,))
        return cur.fetchall()
    except (sqlite3.Error, AttributeError) as e:
        logger.info(f"Database error while fetching key '{db_key}': {e}")
        return []

def write_to_disk(tcp_results, udp_results, dataset_config: DatasetConfig):
    if tcp_results:
        with open(dataset_config.tcp_out, "ab") as f:
            pickle.dump(tcp_results, f, protocol=pickle.HIGHEST_PROTOCOL)
        print(f"Appended {len(tcp_results)} TCP flows to {dataset_config.tcp_out}")

    if udp_results:
        with open(dataset_config.udp_out, "ab") as f:
            pickle.dump(udp_results, f, protocol=pickle.HIGHEST_PROTOCOL)
        print(f"Appended {len(udp_results)} UDP flows to {dataset_config.udp_out}")

def main():
    parser = argparse.ArgumentParser(description="Unified PCAP Labeling Script")
    parser.add_argument("--dataset", type=str, required=True, choices=["CICIDS2017", "CICDDOS2019", "UNSW"], help="Dataset to process")
    args = parser.parse_args()

    # Factory
    if args.dataset == "CICIDS2017":
        dataset_config = CICIDS2017Config()
    elif args.dataset == "CICDDOS2019":
        dataset_config = CICDDOS2019Config()
    elif args.dataset == "UNSW":
        dataset_config = UNSWConfig()
    else:
        raise ValueError("Invalid dataset")

    # Setup Logging
    logging.basicConfig(
        filename=dataset_config.log_path / f'pcap_{dataset_config.name.lower()}_labeling_errors.log',
        level=logging.INFO,
        format='%(asctime)s [%(levelname)s] %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    logger = logging.getLogger(__name__)
    logger.info(f"Starting processing for {dataset_config.name}")

    # Load Keys
    logger.info("Loading unique keys...")
    with open(dataset_config.paths.unique_keys_path, "rb") as f:
        unique_keys = pickle.load(f)
    logger.info(f"Loaded {len(unique_keys)} unique keys.")

    # DB Connection
    logger.info("Connecting to SQLite database...")
    try:
        conn = sqlite3.connect(f"file:{dataset_config.db_path}?mode=ro", uri=True)
        conn.execute("PRAGMA query_only=ON;")
        conn.execute("PRAGMA journal_mode=OFF;")
        conn.execute("PRAGMA synchronous=OFF;")
        conn.execute("PRAGMA temp_store=MEMORY;")
        conn.execute("PRAGMA cache_size=-200000;")
        cur = conn.cursor()
    except sqlite3.Error as e:
        logger.error(f"Database error: {e}")
        sys.exit(1)

    tcp_results_df = []
    udp_results_df = []
    attack_num_records = {}
    key_list = list(unique_keys)
    random.shuffle(key_list)

    for idx, key in tqdm(enumerate(key_list), total=len(key_list), desc=f"Processing {dataset_config.name}"):
        if idx % 2000 == 0 and idx != 0:
            write_to_disk(tcp_results_df, udp_results_df, dataset_config)
            tcp_results_df.clear()
            udp_results_df.clear()
            logger.info(attack_num_records)

        # Normalize key and prepare query params
        srcip, sport, dstip, dsport, protocol = dataset_config.normalize_key(key)
        
        # Query Flow Metadata
        params = (srcip, dstip, sport, dsport, dstip, srcip, dsport, sport, protocol)
        df_selected_flow = pd.read_sql_query(dataset_config.get_sql_query(), conn, params=params)

        if df_selected_flow.empty:
            continue

        # Quota Check
        labels_present = df_selected_flow["label"].str.lower().dropna().unique()
        if not any(labels_present):
            continue
        if all(attack_num_records.get(lbl, 0) >= dataset_config.num_per_attack for lbl in labels_present):
            continue

        # Retrieve Session from DB
        fwd_key = (srcip, sport, dstip, dsport, protocol)
        rev_key = (dstip, dsport, srcip, sport, protocol)
        # Note: min() works for both int and str protocols if consistent
        normalized_key = min(fwd_key, rev_key) 
        
        # Construct DB Key
        if isinstance(protocol, int):
            p_str = "TCP" if protocol == 6 else "UDP"
            db_key = f"{p_str}-{normalized_key[0]}:{normalized_key[1]}-{normalized_key[2]}:{normalized_key[3]}"
        else:
            # UNSW case: protocol is already "TCP"/"UDP"
            p_str = protocol
            db_key = f"{protocol}-{normalized_key[0]}:{normalized_key[1]}-{normalized_key[2]}:{normalized_key[3]}"

        rows = get_session_details(db_key, cur, logger)
        if len(rows) != 1:
            continue

        # Decompress and Parse
        try:
            loaded_packets = pickle.loads(zlib.decompress(rows[0][7]))
            records = [parse_packets(p, normalized_key[0], normalized_key[2]) for p in loaded_packets]
            pcap_df = pd.DataFrame(records)
            pcap_df['Timestamp_float'] = pd.to_numeric(pcap_df['Timestamp_float'], errors='coerce')
            pcap_df = pcap_df.sort_values(by='Timestamp_float').reset_index(drop=True)
        except Exception as e:
            logger.error(f"Failed to process packets for key {db_key}: {e}")
            continue

        # Protocol Specific Logic
        if p_str == "TCP":
            tcp_sessions_df = split_tcp_sessions_df(pcap_df)
            for pcap_flow_df in tcp_sessions_df:
                label_str = ""
                # Match against all candidate labeled flows
                for _, labeled_flow in df_selected_flow.iterrows():
                    if dataset_config.match_tcp(pcap_flow_df, labeled_flow):
                        if label_str == "" or labeled_flow['label'].lower() == label_str:
                            label_str = labeled_flow['label'].lower()
                        else:
                            # Conflict/Ambiguity
                            label_str = "" 
                            break
                
                if label_str != "":
                    pcap_flow_df = pcap_flow_df.copy()
                    pcap_flow_df['label'] = label_str
                    pcap_flow_df["transport"] = p_str
                    tcp_results_df.append(pcap_flow_df)
                    if attack_num_records.get(label_str, 0) < dataset_config.num_per_attack:
                        attack_num_records[label_str] = attack_num_records.get(label_str, 0) + 1

        elif p_str == "UDP":
            # Check for mixed labels
            key_cols = df_selected_flow.columns.difference(['label'])
            mixed = df_selected_flow.groupby(list(key_cols))['label'].transform('nunique') > 1
            df_clean = df_selected_flow[~mixed].reset_index(drop=True)

            for _, upd_flow in df_clean.iterrows():
                label_str = upd_flow['label'].lower()
                filtered_df = dataset_config.match_udp(pcap_df, upd_flow)

                if label_str != "" and not filtered_df.empty:
                    filtered_df['label'] = label_str
                    filtered_df["transport"] = p_str
                    udp_results_df.append(filtered_df)
                    if attack_num_records.get(label_str, 0) < dataset_config.num_per_attack:
                        attack_num_records[label_str] = attack_num_records.get(label_str, 0) + 1

    # Final Write
    write_to_disk(tcp_results_df, udp_results_df, dataset_config)
    logger.info(f"Processing finished. Stats: {attack_num_records}")
    conn.close()

if __name__ == "__main__":
    main()