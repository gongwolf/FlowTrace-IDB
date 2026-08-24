# Imports moved to top of file
import pandas as pd
import numpy as np
from datetime import datetime
import re
import ast 


def compute_packet_length_stats(packets):
    """
    Safely compute packet length statistics, handling empty or single-packet lists.
    """
    if packets.empty:
        return (0, 0, 0, 0)
    
    std = packets.std()
    # std() of a single value is NaN. We want 0.
    return (
        packets.max(),
        packets.min(),
        packets.mean(),
        0 if pd.isna(std) else std
    )

def stats(arr):
    """
    Helper function for safe statistics on IAT arrays.
    """
    return {
        'total': np.sum(arr) if len(arr) > 0 else 0,
        'mean': np.mean(arr) if len(arr) > 0 else 0,
        'std': np.std(arr) if len(arr) > 0 else 0,
        'max': np.max(arr) if len(arr) > 0 else 0,
        'min': np.min(arr) if len(arr) > 0 else 0
    }

def get_init_win(packets):
    """
    Safely get the first available window size from a series of packets.
    """
    if 'Window Size' not in packets.columns:
        return 0
    win_sizes = packets['Window Size'].dropna().astype(int)
    return win_sizes.iloc[0] if not win_sizes.empty else 0

def compute_bulk_features(flow, direction_mask, direction_label, timestamps_ns):
    """
    Compute bulk transfer features.
    Refined to use correct time units (nanoseconds).
    """
    # Timestamps are already filtered by direction_mask
    packet_lengths = flow[direction_mask]['Packet Length'].values
    
    if len(timestamps_ns) < 2:
        return {f'{direction_label} Avg Bytes/Bulk': 0, f'{direction_label} Avg Packets/Bulk': 0, f'{direction_label} Avg Bulk Rate': 0}

    # A "bulk" is defined by a gap of 1 second (1,000,000,000 ns)
    bulk_gap_threshold_ns = 1_000_000_000 
    
    bulk_pkt_count = 0
    bulk_byte_count = 0
    bulk_session_count = 0
    
    current_bulk_start_ns = 0
    current_bulk_end_ns = 0
    current_bulk_pkt_count = 0
    current_bulk_byte_count = 0

    prev_ts_ns = timestamps_ns[0]
    
    for i in range(1, len(timestamps_ns)):
        ts_ns = timestamps_ns[i]
        pkt_len = packet_lengths[i]

        if (ts_ns - prev_ts_ns) > bulk_gap_threshold_ns:
            # Gap detected, check if previous run was a bulk
            # Using >= 4 packets as a bulk, matching original logic
            if current_bulk_pkt_count >= 4:
                bulk_session_count += 1
                bulk_pkt_count += current_bulk_pkt_count
                bulk_byte_count += current_bulk_byte_count
            
            # Reset for next potential bulk
            current_bulk_start_ns = ts_ns
            current_bulk_pkt_count = 1
            current_bulk_byte_count = pkt_len
        else:
            # No gap, continue bulk
            if current_bulk_pkt_count == 0:
                 current_bulk_start_ns = ts_ns # Start of first bulk
            
            current_bulk_pkt_count += 1
            current_bulk_byte_count += pkt_len
            current_bulk_end_ns = ts_ns # Update end time
            
        prev_ts_ns = ts_ns

    # Check the last bulk session
    if current_bulk_pkt_count >= 4:
        bulk_session_count += 1
        bulk_pkt_count += current_bulk_pkt_count
        bulk_byte_count += current_bulk_byte_count
        
    # Calculate rates
    avg_bytes_per_bulk = bulk_byte_count / bulk_session_count if bulk_session_count > 0 else 0
    avg_pkts_per_bulk = bulk_pkt_count / bulk_session_count if bulk_session_count > 0 else 0
    
    # Calculate bulk duration in seconds
    total_bulk_duration_s = (current_bulk_end_ns - current_bulk_start_ns) / 1e9
    avg_bulk_rate = bulk_byte_count / total_bulk_duration_s if total_bulk_duration_s > 0 else 0

    return {
        f'{direction_label} Avg Bytes/Bulk': avg_bytes_per_bulk,
        f'{direction_label} Avg Packets/Bulk': avg_pkts_per_bulk,
        f'{direction_label} Avg Bulk Rate': avg_bulk_rate
    }

def safe_stats(arr):
    """
    Safely get stats from active/idle arrays.
    """
    return (
        np.mean(arr) if arr else 0,
        np.std(arr) if arr else 0,
        max(arr) if arr else 0,
        min(arr) if arr else 0
    )
    
def calculate_flow_features(flow_df):
    
    if flow_df.empty:
        return {} # Return empty dict if no data

    flow_df = flow_df.copy()

    # The PKL files store Timestamp as a formatted string; the duration and
    # inter-arrival features below need real datetimes. Convert here so a flow
    # can be passed straight from utils.pickle_tools without preprocessing.
    if not pd.api.types.is_datetime64_any_dtype(flow_df['Timestamp']):
        flow_df['Timestamp'] = pd.to_datetime(flow_df['Timestamp'])

    flow_df = flow_df.sort_values(by='Timestamp')

    # Ensure Segment Size is present (Header Length)
    if 'Segment Size' not in flow_df.columns:
        protocol = flow_df['Protocol'].iloc[0]
        if protocol == 'UDP':
            flow_df['Segment Size'] = 28
        elif protocol == 'TCP':
            flow_df['Segment Size'] = 40 # Default
        else:
            flow_df['Segment Size'] = 0

    src_ip = flow_df['Source IP'].iloc[0]
    dst_ip = flow_df['Destination IP'].iloc[0]
    forward_mask = flow_df['Source IP'] == src_ip
    backward_mask = ~forward_mask

    flow_start = flow_df['Timestamp'].iloc[0]
    flow_end = flow_df['Timestamp'].iloc[-1]
    flow_duration = (flow_end - flow_start).total_seconds() * 1e6  # microseconds
    # Handle division by zero if duration is 0
    if flow_duration == 0:
        flow_duration = 1 # Set to 1 microsecond to avoid Div/0

    fwd_lengths = flow_df[forward_mask]['Packet Length']
    bwd_lengths = flow_df[backward_mask]['Packet Length']
    total_fwd_packets = len(fwd_lengths)
    total_bwd_packets = len(bwd_lengths)
    total_length_fwd = fwd_lengths.sum()
    total_length_bwd = bwd_lengths.sum()

    flow_bytes_s = (total_length_fwd + total_length_bwd) / (flow_duration / 1e6)
    flow_pkts_s = (total_fwd_packets + total_bwd_packets) / (flow_duration / 1e6)

    # Get all timestamps in nanoseconds
    timestamps = flow_df['Timestamp'].values.astype(np.int64)
    # Calculate IAT in microseconds
    iat_all = np.diff(timestamps) / 1000  
    
    flow_iat_mean = np.mean(iat_all) if len(iat_all) > 0 else 0
    flow_iat_std = np.std(iat_all) if len(iat_all) > 0 else 0
    flow_iat_max = np.max(iat_all) if len(iat_all) > 0 else 0
    flow_iat_min = np.min(iat_all) if len(iat_all) > 0 else 0

    fwd_ts_ns = flow_df[forward_mask]['Timestamp'].values.astype(np.int64)
    bwd_ts_ns = flow_df[backward_mask]['Timestamp'].values.astype(np.int64)
    # IATs in microseconds
    fwd_iat = np.diff(fwd_ts_ns) / 1000
    bwd_iat = np.diff(bwd_ts_ns) / 1000

    fwd_stats = stats(fwd_iat)
    bwd_stats = stats(bwd_iat)

    pkt_lengths = flow_df['Packet Length']
    # Use describe() for efficient stats
    pkt_len_stats = pkt_lengths.describe()
    pkt_len_mean = pkt_len_stats.get('mean', 0)
    pkt_len_std = pkt_len_stats.get('std', 0)
    pkt_len_var = pkt_len_std**2
    pkt_len_max = pkt_len_stats.get('max', 0)
    pkt_len_min = pkt_len_stats.get('min', 0)

    fwd_max, fwd_min, fwd_mean, fwd_std = compute_packet_length_stats(fwd_lengths)
    bwd_max, bwd_min, bwd_mean, bwd_std = compute_packet_length_stats(bwd_lengths)

    # --- Refined Flag Handling ---
    # This now handles UDP flows where 'TCP Flag Bits' might not exist
    # or just be 0
    fin_flag_count = 0
    syn_flag_count = 0
    rst_flag_count = 0
    psh_flag_count = 0
    ack_flag_count = 0
    urg_flag_count = 0
    ece_flag_count = 0
    cwe_flag_count = 0
    fwd_psh = 0
    bwd_psh = 0
    fwd_urg = 0
    bwd_urg = 0

    if 'TCP Flag Bits' in flow_df.columns:
        flag_bits = flow_df['TCP Flag Bits']
        fin_flag_count = ((flag_bits & 0x01) > 0).sum()
        syn_flag_count = ((flag_bits & 0x02) > 0).sum()
        rst_flag_count = ((flag_bits & 0x04) > 0).sum()
        psh_flag_count = ((flag_bits & 0x08) > 0).sum()
        ack_flag_count = ((flag_bits & 0x10) > 0).sum()
        urg_flag_count = ((flag_bits & 0x20) > 0).sum()
        ece_flag_count = ((flag_bits & 0x40) > 0).sum()
        cwe_flag_count = ((flag_bits & 0x80) > 0).sum()
        
        fwd_psh = ((flow_df[forward_mask]['TCP Flag Bits'] & 0x08) > 0).sum()
        bwd_psh = ((flow_df[backward_mask]['TCP Flag Bits'] & 0x08) > 0).sum()
        fwd_urg = ((flow_df[forward_mask]['TCP Flag Bits'] & 0x20) > 0).sum()
        bwd_urg = ((flow_df[backward_mask]['TCP Flag Bits'] & 0x20) > 0).sum()

    # 'Segment Size' is assumed to be Header Length (IP + TCP/UDP)
    # based on the parser.
    fwd_header_len_sum = flow_df[forward_mask]['Segment Size'].sum()
    bwd_header_len_sum = flow_df[backward_mask]['Segment Size'].sum()
    
    fwd_pkts_s = total_fwd_packets / (flow_duration / 1e6)
    bwd_pkts_s = total_bwd_packets / (flow_duration / 1e6)

    avg_pkt_size = pkt_len_mean
    avg_fwd_seg_size = fwd_mean  # This feature is (confusingly) Fwd Packet Length Mean
    avg_bwd_seg_size = bwd_mean  # This feature is (confusingly) Bwd Packet Length Mean
    down_up_ratio = total_bwd_packets / total_fwd_packets if total_fwd_packets > 0 else 0
    
    # This feature is Min Fwd Header Length
    min_seg_size_fwd = flow_df[forward_mask]['Segment Size'].min() if total_fwd_packets > 0 else 0
    
    # This feature is 'count of fwd packets with payload'
    # We use Packet Length > Header Size (from Segment Size col)
    fwd_header_sizes = flow_df[forward_mask]['Segment Size']
    act_data_pkt_fwd = (fwd_lengths > fwd_header_sizes).sum()

    # --- Refined Init Win ---
    init_win_fwd = get_init_win(flow_df[forward_mask])
    init_win_bwd = get_init_win(flow_df[backward_mask])

    # --- Refined Bulk Features ---
    fwd_bulk = compute_bulk_features(flow_df, forward_mask, 'Fwd', fwd_ts_ns)
    bwd_bulk = compute_bulk_features(flow_df, backward_mask, 'Bwd', bwd_ts_ns)

    # --- Refined Active/Idle ---
    # All times in microseconds
    active_threshold_us = 1_000_000  # 1 second
    timestamps_us = timestamps / 1000
    
    active_windows, idle_windows = [], []
    
    if len(timestamps_us) > 1:
        last_time_us = timestamps_us[0]
        current_active_start_us = last_time_us
        
        for t_us in timestamps_us[1:]:
            idle_duration = t_us - last_time_us
            if idle_duration > active_threshold_us:
                # End of an active period
                active_duration = last_time_us - current_active_start_us
                if active_duration > 0:
                    active_windows.append(active_duration)
                
                # This is an idle period
                idle_windows.append(idle_duration)
                
                # Start new active period
                current_active_start_us = t_us
            
            last_time_us = t_us
        
        # Add the last active period
        last_active_duration = last_time_us - current_active_start_us
        if last_active_duration > 0:
            active_windows.append(last_active_duration)

    active_mean, active_std, active_max, active_min = safe_stats(active_windows)
    idle_mean, idle_std, idle_max, idle_min = safe_stats(idle_windows)

    return {
        'Source IP': src_ip,
        'Source Port': flow_df['Source Port'].iloc[0],
        'Destination IP': dst_ip,
        'Destination Port': flow_df['Destination Port'].iloc[0],
        'Protocol': flow_df['Protocol'].iloc[0],
        'Timestamp': flow_df['Timestamp'].iloc[0],
        'Flow Duration': flow_duration,
        'Total Fwd Packets': total_fwd_packets,
        'Total Backward Packets': total_bwd_packets,
        'Total Length of Fwd Packets': total_length_fwd,
        'Total Length of Bwd Packets': total_length_bwd,
        'Fwd Packet Length Max': fwd_max,
        'Fwd Packet Length Min': fwd_min,
        'Fwd Packet Length Mean': fwd_mean,
        'Fwd Packet Length Std': fwd_std,
        'Bwd Packet Length Max': bwd_max,
        'Bwd Packet Length Min': bwd_min,
        'Bwd Packet Length Mean': bwd_mean,
        'Bwd Packet Length Std': bwd_std,
        'Flow Bytes/s': flow_bytes_s,
        'Flow Packets/s': flow_pkts_s,
        'Flow IAT Mean': flow_iat_mean,
        'Flow IAT Std': flow_iat_std,
        'Flow IAT Max': flow_iat_max,
        'Flow IAT Min': flow_iat_min,
        'Fwd IAT Total': fwd_stats['total'],
        'Fwd IAT Mean': fwd_stats['mean'],
        'Fwd IAT Std': fwd_stats['std'],
        'Fwd IAT Max': fwd_stats['max'],
        'Fwd IAT Min': fwd_stats['min'],
        'Bwd IAT Total': bwd_stats['total'],
        'Bwd IAT Mean': bwd_stats['mean'],
        'Bwd IAT Std': bwd_stats['std'],
        'Bwd IAT Max': bwd_stats['max'],
        'Bwd IAT Min': bwd_stats['min'],
        'Fwd PSH Flags': fwd_psh,
        'Bwd PSH Flags': bwd_psh,
        'Fwd URG Flags': fwd_urg,
        'Bwd URG Flags': bwd_urg,
        'Fwd Header Length': fwd_header_len_sum,
        'Bwd Header Length': bwd_header_len_sum,
        'Fwd Packets/s': fwd_pkts_s,
        'Bwd Packets/s': bwd_pkts_s,
        'Min Packet Length': pkt_len_min,
        'Max Packet Length': pkt_len_max,
        'Packet Length Mean': pkt_len_mean,
        'Packet Length Std': pkt_len_std,
        'Packet Length Variance': pkt_len_var,
        'FIN Flag Count': fin_flag_count,
        'SYN Flag Count': syn_flag_count,
        'RST Flag Count': rst_flag_count,
        'PSH Flag Count': psh_flag_count,
        'ACK Flag Count': ack_flag_count,
        'URG Flag Count': urg_flag_count,
        'CWE Flag Count': cwe_flag_count,
        'ECE Flag Count': ece_flag_count,
        'Down/Up Ratio': down_up_ratio,
        'Average Packet Size': avg_pkt_size,
        'Avg Fwd Segment Size': avg_fwd_seg_size,
        'Avg Bwd Segment Size': avg_bwd_seg_size,
        'Fwd Header Length.1': fwd_header_len_sum, # Duplicate as in original
        **fwd_bulk,
        **bwd_bulk,
        'Subflow Fwd Packets': total_fwd_packets,
        'Subflow Fwd Bytes': total_length_fwd,
        'Subflow Bwd Packets': total_bwd_packets,
        'Subflow Bwd Bytes': total_length_bwd,
        'Init_Win_bytes_forward': init_win_fwd,
        'Init_Win_bytes_backward': init_win_bwd,
        'act_data_pkt_fwd': act_data_pkt_fwd,
        'min_seg_size_forward': min_seg_size_fwd,
        'Active Mean': active_mean,
        'Active Std': active_std,
        'Active Max': active_max,
        'Active Min': active_min,
        'Idle Mean': idle_mean,
        'Idle Std': idle_std,
        'Idle Max': idle_max,
        'Idle Min': idle_min,
        'Label': flow_df['label'].iloc[0] if 'label' in flow_df.columns else ''
    }

def parse_raw_flow_data(prompt_str, steps, label):
    intent = label
    parsed_prompt = {}
    for line in prompt_str.split('\n'):
        if ': ' in line:
            k, v = line.split(': ', 1)
            try:
                parsed_prompt[k] = ast.literal_eval(v)
            except (ValueError, SyntaxError):
                parsed_prompt[k] = v

    # Extract window_init from tcp_defaults if available
    tcp_defaults = parsed_prompt.get('tcp_defaults', {})
    window_init = None
    if isinstance(tcp_defaults, dict):
        window_init = tcp_defaults.get('window_init')

    protocol = parsed_prompt.get('proto', 'TCP')
    roles = parsed_prompt.get('roles', {})
    
    if isinstance(roles, dict):
        sender = str(roles.get('sender', '0.0.0.0:0'))
        receiver = str(roles.get('receiver', '0.0.0.0:0'))
        
        # Use rsplit to handle potential IPv6 or other formats safely
        if ':' in sender:
            sender_ip, sender_port_str = sender.rsplit(':', 1)
            try:
                sender_port = int(sender_port_str)
            except ValueError:
                sender_port = 0
        else:
            sender_ip, sender_port = sender, 0
            
        if ':' in receiver:
            receiver_ip, receiver_port_str = receiver.rsplit(':', 1)
            try:
                receiver_port = int(receiver_port_str)
            except ValueError:
                receiver_port = 0
        else:
            receiver_ip, receiver_port = receiver, 0
        

    if protocol == 'TCP':
        fwd_header_size = 40 # 20 (IP) + 20 (TCP)
        bwd_header_size = 40
    elif protocol == 'UDP':
        fwd_header_size = 28 # 20 (IP) + 8 (UDP)
        bwd_header_size = 28
    else:
        fwd_header_size = 20
        bwd_header_size = 20

    parsed_packets = []

    # Use a base timestamp for the flow
    flow_start_time = datetime.now()
    # Use a fixed, arbitrary base timestamp for reproducibility
    flow_start_time = pd.Timestamp('2024-01-01 12:00:00')
    
    for packet in steps:
        actor = packet.get('actor')
        
        # Determine packet direction and metadata
        if actor == 'sender':
            src_ip, src_port = sender_ip, sender_port
            dst_ip, dst_port = receiver_ip, receiver_port
            header_size = fwd_header_size
        else: # 'receiver'
            src_ip, src_port = receiver_ip, receiver_port
            dst_ip, dst_port = sender_ip, sender_port
            header_size = bwd_header_size

        at_ms = packet.get('at_ms')
        if at_ms is None:
            at_ms = 0
        elif isinstance(at_ms, str):
            try:
                at_ms = float(at_ms)
            except ValueError:
                at_ms = 0

        timestamp = flow_start_time + pd.to_timedelta(at_ms, unit='ms')
        
        payload_size = packet.get('bytes')
        if payload_size is None:
            payload_size = 0
        elif isinstance(payload_size, str):
            try:
                payload_size = int(payload_size)
            except ValueError:
                payload_size = 0
        packet_length = payload_size + header_size
    
        # 'Segment Size' is used by the function to mean "Header Length"
        # This is based on the CIC-IDS feature set naming convention
        segment_size = header_size

        # Get TCP flags, default to 0 for UDP
        flag_bits = packet.get('flags_bits', 0)
        
        # Try to get window size if present, otherwise NaN
        window_size = packet.get('window', packet.get('win'))
        
        flags = packet.get('flags')
        if not isinstance(flags, (list, tuple, str)):
            flags = []

        if window_size is None:
            # If missing, try to use window_init for SYN packets in TCP
            if protocol == 'TCP' and (packet.get('syn') or 'SYN' in flags):
                if window_init is not None:
                    window_size = window_init
        
        if window_size is None:
            window_size = np.nan


        parsed_packets.append({
            'Timestamp': timestamp,
            'Source IP': src_ip,
            'Destination IP': dst_ip,
            'Source Port': src_port,
            'Destination Port': dst_port,
            'Protocol': protocol,
            'Packet Length': packet_length,
            'TCP Flag Bits': flag_bits,
            'Segment Size': segment_size, # Renamed to 'Segment Size' for the function
            'Window Size': window_size,
            'label': intent
        })

    return pd.DataFrame(parsed_packets)