import argparse
import gc
import logging
import os
import pickle
import sys

import numpy as np
import pandas as pd
from tqdm import tqdm

# Redirect deprecated numpy import paths used by older pickles.
try:
    from numpy import _core

    sys.modules['numpy.core.numeric'] = _core.numeric
except (ImportError, AttributeError):
    pass

logger = logging.getLogger(__name__)

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import config
from metadata_utils import build_flow_metadata

DEFAULT_FILES = [str(path) for path in config.all_labeled_pkls()]

BATCH_FLUSH_SIZE = 50000


def detect_dataset_name(file_path):
    file_path_lower = file_path.lower()
    if 'cicids2017' in file_path_lower:
        return 'CICIDS2017'
    if 'cicddos2019' in file_path_lower:
        return 'CICDDoS2019'
    if 'unsw' in file_path_lower:
        return 'UNSW-NB15'
    return 'unknown'


def normalize_protocol(value, ip_proto_value):
    if pd.notna(value) and str(value).strip():
        return str(value).strip().lower()

    proto_map = {
        1: 'icmp',
        6: 'tcp',
        17: 'udp',
    }
    try:
        return proto_map.get(int(ip_proto_value), 'other')
    except (TypeError, ValueError):
        return 'other'


def recover_payload_bytes(payload_raw):
    if isinstance(payload_raw, bytes):
        return payload_raw
    if pd.isna(payload_raw) or payload_raw == '':
        return b''
    if isinstance(payload_raw, str):
        # The pickles store payloads after utf-8 decode(errors='ignore').
        # Re-encoding recovers the valid utf-8 subsequences exactly; dropped
        # invalid bytes cannot be reconstructed from these pickles.
        return payload_raw.encode('utf-8')
    return str(payload_raw).encode('utf-8')


def payload_vector_from_bytes(payload_bytes, max_len):
    if not payload_bytes:
        return None

    vector = np.zeros(max_len, dtype=np.uint8)
    truncated = payload_bytes[:max_len]
    vector[: len(truncated)] = np.frombuffer(truncated, dtype=np.uint8)
    return vector


def add_timing_columns(flow_df):
    flow_df = flow_df.copy()

    if 'Timestamp_float' in flow_df.columns:
        sort_time = pd.to_numeric(flow_df['Timestamp_float'], errors='coerce')
    elif 'Timestamp' in flow_df.columns:
        timestamp_series = pd.to_datetime(flow_df['Timestamp'], errors='coerce')
        sort_time = timestamp_series.astype('int64') / 1e9
    else:
        sort_time = pd.Series(np.zeros(len(flow_df), dtype=np.float64), index=flow_df.index)

    flow_df['_sort_time'] = sort_time.fillna(0.0).astype(np.float64)
    flow_df['stime'] = np.floor(flow_df['_sort_time']).astype(np.int64)
    flow_df = flow_df.sort_values('_sort_time').reset_index(drop=True)
    flow_df['t_delta'] = flow_df['_sort_time'].diff().fillna(0.0).astype(np.float32)
    flow_df.drop(columns=['_sort_time'], inplace=True)
    return flow_df


def build_packet_record(pkt, payload_vector, flow_metadata):
    record = {
        'dataset': flow_metadata.get('dataset', 'unknown'),
        'source_file': flow_metadata.get('source_file', ''),
        'capture_date': flow_metadata.get('capture_date', ''),
        'transport': flow_metadata.get('transport', ''),
        'session_key': flow_metadata.get('session_key', ''),
        'flow_uid': flow_metadata.get('flow_uid', ''),
        'sttl': int(pkt.get('TTL', 0)) if pd.notna(pkt.get('TTL')) else 0,
        'total_len': int(pkt.get('Packet Length', 0)) if pd.notna(pkt.get('Packet Length')) else 0,
        't_delta': float(pkt.get('t_delta', 0.0)),
        'protocol_m': normalize_protocol(pkt.get('transport', pkt.get('Protocol')), pkt.get('IP Proto')),
        'label': str(pkt.get('label', '')).strip().lower(),
    }
    record.update({f'payload_byte_{idx}': int(value) for idx, value in enumerate(payload_vector, start=1)})
    return record


def flush_records(records, output_csv, headers_written):
    if not records:
        return headers_written

    df_chunk = pd.DataFrame(records)
    mode = 'a' if headers_written else 'w'
    df_chunk.to_csv(output_csv, mode=mode, header=not headers_written, index=False)
    del df_chunk
    records.clear()
    gc.collect()
    return True


def process_pkl_to_payload_csv(file_path, output_csv, max_len, max_packets=None):
    logger.info('Processing file: %s', file_path)
    if not os.path.exists(file_path):
        logger.warning('File not found: %s', file_path)
        return None

    if os.path.exists(output_csv):
        os.remove(output_csv)

    headers_written = False
    records = []

    total_packets = 0
    kept_packets = 0
    dropped_empty_payload = 0
    dropped_unrecoverable = 0
    lossy_rows = 0

    with open(file_path, 'rb') as handle:
        with tqdm(desc=f'Extracting {os.path.basename(file_path)}', unit='batch') as progress:
            while True:
                if max_packets is not None and kept_packets >= max_packets:
                    break

                try:
                    batch = pickle.load(handle)
                except EOFError:
                    break

                for flow_df in batch:
                    if flow_df is None or flow_df.empty:
                        continue

                    flow_df = add_timing_columns(flow_df)
                    flow_metadata = build_flow_metadata(file_path, flow_df)

                    for _, pkt in flow_df.iterrows():
                        total_packets += 1

                        payload_length = pkt.get('Payload Length', 0)
                        try:
                            payload_length = int(payload_length) if pd.notna(payload_length) else 0
                        except (TypeError, ValueError):
                            payload_length = 0

                        payload_bytes = recover_payload_bytes(pkt.get('Payload Raw'))
                        if payload_length <= 0 or len(payload_bytes) == 0:
                            if payload_length > 0:
                                dropped_unrecoverable += 1
                            else:
                                dropped_empty_payload += 1
                            continue

                        if len(payload_bytes) != payload_length:
                            lossy_rows += 1

                        payload_vector = payload_vector_from_bytes(payload_bytes, max_len)
                        if payload_vector is None or not payload_vector.any():
                            dropped_unrecoverable += 1
                            continue

                        records.append(build_packet_record(pkt, payload_vector, flow_metadata))
                        kept_packets += 1

                        if len(records) >= BATCH_FLUSH_SIZE:
                            headers_written = flush_records(records, output_csv, headers_written)

                        if max_packets is not None and kept_packets >= max_packets:
                            break

                    if max_packets is not None and kept_packets >= max_packets:
                        break

                progress.update(1)
                progress.set_postfix(
                    packets=total_packets,
                    kept=kept_packets,
                    empty=dropped_empty_payload,
                    unrecoverable=dropped_unrecoverable,
                )
                del batch
                gc.collect()

    headers_written = flush_records(records, output_csv, headers_written)
    logger.info(
        'Finished %s | total=%d kept=%d empty_payload=%d unrecoverable=%d lossy_rows=%d',
        file_path,
        total_packets,
        kept_packets,
        dropped_empty_payload,
        dropped_unrecoverable,
        lossy_rows,
    )
    return output_csv if headers_written else None


def append_to_combined_csv(source_csv, combined_out_path, combined_header_written):
    chunk_size = 25000
    for chunk in pd.read_csv(source_csv, chunksize=chunk_size):
        mode = 'a' if combined_header_written else 'w'
        chunk.to_csv(combined_out_path, mode=mode, header=not combined_header_written, index=False)
        combined_header_written = True
        del chunk
        gc.collect()
    return combined_header_written


def main():
    parser = argparse.ArgumentParser(
        description='Build a Payload-Byte-style feature CSV from locally generated packet pickles.'
    )
    parser.add_argument('files', nargs='*', help='Path to packet pickle files.')
    parser.add_argument(
        '--output_dir',
        '-o',
        default=str(config.PROPOSED_PAYLOAD_FEATURES.parent),
        help='Directory to save the feature CSV files.',
    )
    parser.add_argument(
        '--length',
        '-l',
        type=int,
        default=1500,
        help='Payload byte length. Payload-Byte uses 1500.',
    )
    parser.add_argument(
        '--max_packets',
        type=int,
        help='Stop after this many packets per file. Use for smoke tests; omit for a full run.',
    )
    parser.add_argument('--log_file', help='Optional log file path.')
    args = parser.parse_args()

    handlers = [logging.StreamHandler(sys.stdout)]
    if args.log_file:
        handlers.append(logging.FileHandler(args.log_file, mode='w'))
    logging.basicConfig(level=logging.INFO, format='%(message)s', handlers=handlers, force=True)

    files_to_process = args.files if args.files else DEFAULT_FILES
    os.makedirs(args.output_dir, exist_ok=True)

    combined_out_path = os.path.join(args.output_dir, f'all_payloadbyte_features_{args.length}.csv')
    if os.path.exists(combined_out_path):
        os.remove(combined_out_path)

    combined_header_written = False

    for file_path in files_to_process:
        base_name = os.path.basename(file_path).replace('.pkl', f'_payloadbyte_features_{args.length}.csv')
        output_csv = os.path.join(args.output_dir, base_name)
        built_csv = process_pkl_to_payload_csv(file_path, output_csv, args.length, args.max_packets)
        if built_csv:
            combined_header_written = append_to_combined_csv(built_csv, combined_out_path, combined_header_written)

    if combined_header_written:
        logger.info('Saved combined CSV to %s', combined_out_path)
    else:
        logger.warning('No records were written. Combined CSV was not created.')


if __name__ == '__main__':
    main()
