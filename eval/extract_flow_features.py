import pickle
import pandas as pd
import os
import sys
import argparse
import numpy as np
from tqdm import tqdm

# Add the project root to sys.path so `config` and `utils` are importable
# regardless of the working directory the script is launched from.
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import config
from utils.flowmeter import calculate_flow_features
from metadata_utils import build_flow_metadata

# Patch sys.modules to redirect deprecated numpy.core.numeric to numpy._core.numeric
try:
    from numpy import _core
    sys.modules['numpy.core.numeric'] = _core.numeric
except (ImportError, AttributeError):
    pass

DEFAULT_FILES = [str(path) for path in config.all_labeled_pkls()]

def summarize_features(features_list, output_csv=None):
    """Prints summary statistics and optionally saves to CSV."""
    if features_list:
        df = pd.DataFrame(features_list)
        if output_csv:
            df.to_csv(output_csv, index=False)
            print(f"Features saved to {output_csv}")

        print("\nFeature Summary:")
        cols = ['Flow Duration', 'Total Fwd Packets', 'Total Backward Packets', 'Init_Win_bytes_forward']
        existing_cols = [c for c in cols if c in df.columns]
        print(df[existing_cols].describe() if existing_cols else df.describe())
        return df
    print("No features extracted.")
    return pd.DataFrame()

def process_pkl_to_df(file_path, output_csv=None, max_flows=None):
    print(f"Processing file: {file_path}")
    if not os.path.exists(file_path):
        print("  [!] File not found.")
        return None

    features_list = []
    failed_count = 0
    
    try:
        with open(file_path, "rb") as f:
            with tqdm(desc=f"Extracting {os.path.basename(file_path)}", unit="batch") as pbar:
                while True:
                    try:
                        # Load a batch of flows (List[pd.DataFrame])
                        batch = pickle.load(f)
                        
                        for flow_df in batch:
                            if max_flows is not None and len(features_list) >= max_flows:
                                break
                            if flow_df is None or flow_df.empty:
                                continue
                            
                            # Ensure Timestamp is datetime for flowmeter
                            if 'Timestamp' in flow_df.columns:
                                flow_df = flow_df.copy()
                                if not pd.api.types.is_datetime64_any_dtype(flow_df['Timestamp']):
                                    flow_df['Timestamp'] = pd.to_datetime(flow_df['Timestamp'])
                            
                            # Extract intent/label
                            intent = "Unknown"
                            if 'label' in flow_df.columns:
                                intent = flow_df['label'].iloc[0]
                            
                            try:
                                # Calculate features using the utility function
                                flow_json = calculate_flow_features(flow_df)
                                flow_json.update(build_flow_metadata(file_path, flow_df))
                                
                                # --- User Requested Logic ---
                                
                                # Check for extreme outliers in Flow Duration (> 1 hour / 3.6e9 microseconds)
                                if flow_json.get('Flow Duration', 0) > 3.6e9:
                                    # print(f"\n[WARN] Extreme Flow Duration detected: {flow_json.get('Flow Duration')}")
                                    # print(f"Intent: {intent}")
                                    failed_count += 1
                                    continue
                                
                                # Debug: Print packet counts for the first 5 flows
                                if len(features_list) < 5:
                                    tqdm.write(f"\n--- Debugging Flow {len(features_list)+1} ---")
                                    tqdm.write(f"Intent: {intent}")
                                    tqdm.write(f"Total Fwd Packets: {flow_json.get('Total Fwd Packets')}")
                                    tqdm.write(f"Total Backward Packets: {flow_json.get('Total Backward Packets')}")
                                    tqdm.write(f"Total packets in step_df: {len(flow_df)}")

                                features_list.append(flow_json)

                            except Exception as e:
                                if failed_count < 5:
                                    tqdm.write(f"  [!] Exception: {e}")
                                failed_count += 1
                                continue
                        
                        pbar.update(1)
                        pbar.set_postfix(flows=len(features_list), failed=failed_count)

                        if max_flows is not None and len(features_list) >= max_flows:
                            tqdm.write(f"  Reached --max_flows={max_flows}; stopping this file.")
                            break

                    except EOFError:
                        break
                    except Exception as e:
                        print(f"  [!] Error reading batch: {e}")
                        break
                    
    except Exception as e:
        print(f"  [!] Error opening file: {e}")

    print(f"Successfully validated {len(features_list)} flows. Failed/Skipped: {failed_count}")
    
    return summarize_features(features_list, output_csv)

def main():
    parser = argparse.ArgumentParser(description="Extract flow features from PCAP pickle files to DataFrame/CSV.")
    parser.add_argument("files", nargs="*", help="Path to pickle files.")
    parser.add_argument(
        "--output_dir",
        "-o",
        default=str(config.PROPOSED_FLOW_FEATURES.parent),
        help="Directory to save feature CSVs.",
    )
    parser.add_argument(
        "--max_flows",
        type=int,
        help="Stop after this many flows per file. Use for smoke tests; omit for a full run.",
    )
    args = parser.parse_args()

    files_to_process = args.files if args.files else DEFAULT_FILES
    
    if not os.path.exists(args.output_dir):
        os.makedirs(args.output_dir)

    all_dfs = []
    for p in files_to_process:
        base_name = os.path.basename(p).replace('.pkl', '_features.csv')
        out_path = os.path.join(args.output_dir, base_name)
        df = process_pkl_to_df(p, out_path, max_flows=args.max_flows)
        if df is not None and not df.empty:
            all_dfs.append(df)

    if all_dfs:
        print("Combining all CSVs...")
        combined_df = pd.concat(all_dfs, ignore_index=True)
        if 'flow_uid' in combined_df.columns:
            combined_df.drop_duplicates(subset=['flow_uid'], inplace=True)
        combined_out_path = os.path.join(args.output_dir, "all_features.csv")
        combined_df.to_csv(combined_out_path, index=False)
        print(f"Saved combined CSV to {combined_out_path}")

if __name__ == "__main__":
    main()
