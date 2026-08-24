import argparse
import logging
import os
import random
import sys

import numpy as np
import pandas as pd
from sklearn.ensemble import AdaBoostClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, precision_recall_fscore_support
from sklearn.neighbors import KNeighborsClassifier
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import LabelEncoder, StandardScaler
import torch
import torch.nn as nn
import torch.optim as optim
from torch.utils.data import DataLoader, Dataset

from split_utils import derive_manifest_path, resolve_group_column, split_dataframe_by_group

logger = logging.getLogger(__name__)

STRICT_DATASET_LABELS = {
    'CICIDS2017': {
        'benign',
        'bot',
        'ddos',
        'dos goldeneye',
        'dos hulk',
        'dos slowhttptest',
        'dos slowloris',
        'ftp-patator',
        'heartbleed',
        'infiltration',
        'portscan',
        'ssh-patator',
        'web attack - brute force',
        'web attack - sql injection',
        'web attack - xss',
    },
    'UNSW-NB15': {
        'analysis',
        'backdoor',
        'dos',
        'exploits',
        'fuzzers',
        'generic',
        'normal',
        'reconnaissance',
        'shellcode',
        'worms',
    },
}

EXTENDED_DATASET_LABELS = {
    **STRICT_DATASET_LABELS,
    'CICDDoS2019': {
        'benign',
        'drdos_dns',
        'drdos_ldap',
        'drdos_mssql',
        'drdos_netbios',
        'drdos_ntp',
        'drdos_snmp',
        'drdos_ssdp',
        'drdos_udp',
        'ldap',
        'mssql',
        'netbios',
        'portmap',
        'syn',
        'tftp',
        'udp',
        'udp-lag',
        'udplag',
        'webddos',
    },
}

BENIGN_TARGET_COUNTS = {
    'CICIDS2017': ('benign', 3328591),
    'UNSW-NB15': ('normal', 2641003),
}

LABEL_ALIASES = {
    'web attack - bruteforce': 'web attack - brute force',
    'web attack - brute force': 'web attack - brute force',
    'web attack – brute force': 'web attack - brute force',
    'web attack - sql injection': 'web attack - sql injection',
    'web attack – sql injection': 'web attack - sql injection',
    'web attack - xss': 'web attack - xss',
    'web attack – xss': 'web attack - xss',
    'port scan': 'portscan',
    'dos slowhttpstest': 'dos slowhttptest',
    'udp lag': 'udp-lag',
}

PROTOCOL_MAP = {
    '1': 'icmp',
    '1.0': 'icmp',
    '6': 'tcp',
    '6.0': 'tcp',
    '17': 'udp',
    '17.0': 'udp',
    'tcp': 'tcp',
    'udp': 'udp',
    'icmp': 'icmp',
    'arp': 'arp',
    'other': 'other',
    'others': 'other',
}


def set_seed(seed):
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed(seed)
        torch.cuda.manual_seed_all(seed)
    torch.backends.cudnn.deterministic = True
    torch.backends.cudnn.benchmark = False


def seed_worker(worker_id):
    worker_seed = torch.initial_seed() % 2**32
    np.random.seed(worker_seed)
    random.seed(worker_seed)


def normalize_text(value):
    text = str(value).strip().lower()
    text = text.replace('–', '-').replace('—', '-')
    return ' '.join(text.split())


def normalize_label(value):
    label = normalize_text(value)
    return LABEL_ALIASES.get(label, label)


def normalize_protocol(value):
    protocol = normalize_text(value)
    return PROTOCOL_MAP.get(protocol, protocol if protocol else 'other')


def normalize_dataset_name(value):
    dataset = normalize_text(value)
    if dataset in {'cicids2017', 'cicids-2017'}:
        return 'CICIDS2017'
    if dataset in {'cicddos2019', 'cicddos-2019'}:
        return 'CICDDoS2019'
    if dataset in {'unsw', 'unsw-nb15', 'unsw_nb15'}:
        return 'UNSW-NB15'
    return 'unknown'


def detect_payload_columns(columns):
    payload_cols = [col for col in columns if col.startswith('payload_byte_')]
    if payload_cols:
        return sorted(payload_cols, key=lambda col: int(col.split('_')[-1]))

    payload_cols = [col for col in columns if col.startswith('byte_')]
    if payload_cols:
        return sorted(payload_cols, key=lambda col: int(col.split('_')[-1]))

    return []


def infer_dataset_from_label(label, dataset_definitions):
    for dataset_name, label_set in dataset_definitions.items():
        if label in label_set:
            return dataset_name
    return 'unknown'


def clean_dataframe(df, payload_cols, dataset_definitions, strict_mode, selected_datasets=None):
    logger.info('Cleaning and standardizing packet features...')
    df = canonicalize_columns(df)

    required_columns = {'sttl', 'total_len', 't_delta', 'protocol_m', 'Label'}
    missing_columns = required_columns.difference(df.columns)
    if missing_columns:
        logger.error('[!] Missing required columns: %s', sorted(missing_columns))
        sys.exit(1)

    df['Label'] = df['Label'].astype(str).map(normalize_label)
    df['protocol_m'] = df['protocol_m'].astype(str).map(normalize_protocol)

    if 'dataset' in df.columns:
        df['dataset'] = df['dataset'].astype(str).map(normalize_dataset_name)
    else:
        df['dataset'] = df['Label'].map(lambda label: infer_dataset_from_label(label, dataset_definitions))

    before_rows = len(df)
    df = df[df['Label'].astype(bool)].copy()
    df = df[df['dataset'] != 'unknown'].copy()

    if selected_datasets:
        df = df[df['dataset'].isin(selected_datasets)].copy()

    dropped_empty_or_unknown = before_rows - len(df)

    payload_mask = df[payload_cols].ne(0).any(axis=1)
    non_payload_count = int((~payload_mask).sum())
    df = df.loc[payload_mask].copy()

    dropped_strict_scope = 0
    if strict_mode:
        before_strict_rows = len(df)
        df = df[df['dataset'].isin(STRICT_DATASET_LABELS)].copy()
        dropped_strict_scope = before_strict_rows - len(df)

    logger.info(
        'Rows after cleaning: %d | dropped_empty_label_or_unknown=%d | dropped_zero_payload=%d | dropped_strict_scope=%d',
        len(df),
        dropped_empty_or_unknown,
        non_payload_count,
        dropped_strict_scope,
    )
    return df.reset_index(drop=True)


def _cap_dataset_bucket(existing_df, new_df, max_rows, seed):
    if max_rows is None:
        if existing_df is None:
            return new_df.reset_index(drop=True)
        return pd.concat([existing_df, new_df], ignore_index=True)

    if existing_df is None:
        combined_df = new_df
    else:
        combined_df = pd.concat([existing_df, new_df], ignore_index=True)

    if len(combined_df) <= max_rows:
        return combined_df.reset_index(drop=True)
    return combined_df.sample(n=max_rows, random_state=seed).reset_index(drop=True)


def normalize_payload_byte_columns(df, payload_cols):
    """Accept Payload-Byte CSVs that store byte values as floats such as 0.0."""
    if not payload_cols:
        return df

    df[payload_cols] = (
        df[payload_cols]
        .apply(pd.to_numeric, errors='coerce')
        .fillna(0)
        .clip(lower=0, upper=255)
        .round()
        .astype(np.uint8)
    )
    return df


def load_data(
    csv_path,
    expected_payload_len,
    strict_mode,
    dataset_definitions,
    selected_datasets=None,
    max_rows_per_dataset=None,
    chunk_rows=None,
    seed=42,
):
    logger.info('Loading data from %s...', csv_path)
    if not os.path.exists(csv_path):
        logger.error('[!] File not found: %s', csv_path)
        sys.exit(1)

    header_df = pd.read_csv(csv_path, nrows=0)
    payload_cols = detect_payload_columns(header_df.columns)
    if not payload_cols:
        logger.error('[!] No payload byte columns detected in %s', csv_path)
        sys.exit(1)

    if strict_mode and len(payload_cols) != expected_payload_len:
        logger.error(
            '[!] Strict mode requires %d payload-byte columns, found %d.',
            expected_payload_len,
            len(payload_cols),
        )
        sys.exit(1)

    keep_cols = set(payload_cols)
    keep_cols.update(
        {
            'sttl',
            'ttl',
            'total_len',
            't_delta',
            'protocol_m',
            'protocol',
            'Protocol',
            'transport',
            'label',
            'Label',
            'dataset',
            'dataset_name',
            'flow_uid',
            'session_key',
            'source_file',
            'capture_date',
            'baseline_group_id',
            'baseline_row_id',
        }
    )

    def use_col(column_name):
        return column_name in keep_cols

    # Some Payload-Byte reference CSVs serialize bytes as float text (e.g., 0.0).
    # Read them as float32 first, then compact them to uint8 after chunk loading.
    dtype_map = {column_name: 'float32' for column_name in payload_cols}
    for column_name in ('sttl', 'ttl', 'total_len', 't_delta'):
        dtype_map[column_name] = 'float32'

    chunk_rows = chunk_rows or 0
    should_stream = bool(max_rows_per_dataset) or chunk_rows > 0

    if not should_stream:
        df = pd.read_csv(csv_path, usecols=use_col, dtype=dtype_map, low_memory=False)
        df = normalize_payload_byte_columns(df, payload_cols)
        logger.info('Data loaded. Shape: %s', df.shape)
        return df, payload_cols

    logger.info(
        'Using chunked loading with chunk_rows=%d and max_rows_per_dataset=%s',
        chunk_rows,
        max_rows_per_dataset,
    )
    dataset_buckets = {}
    chunks = []
    for chunk_df in pd.read_csv(
        csv_path,
        usecols=use_col,
        dtype=dtype_map,
        low_memory=False,
        chunksize=chunk_rows,
    ):
        chunk_df = normalize_payload_byte_columns(chunk_df, payload_cols)
        cleaned_chunk = clean_dataframe(
            chunk_df,
            payload_cols,
            dataset_definitions,
            strict_mode,
            selected_datasets=selected_datasets,
        )
        if cleaned_chunk.empty:
            continue

        if max_rows_per_dataset:
            for dataset_name, dataset_chunk in cleaned_chunk.groupby('dataset'):
                dataset_buckets[dataset_name] = _cap_dataset_bucket(
                    dataset_buckets.get(dataset_name),
                    dataset_chunk,
                    max_rows_per_dataset,
                    seed,
                )
        else:
            chunks.append(cleaned_chunk)

    if max_rows_per_dataset:
        df = pd.concat(dataset_buckets.values(), ignore_index=True) if dataset_buckets else pd.DataFrame(columns=list(keep_cols))
    else:
        df = pd.concat(chunks, ignore_index=True) if chunks else pd.DataFrame(columns=list(keep_cols))

    logger.info('Data loaded after chunk filtering. Shape: %s', df.shape)
    return df, payload_cols


def canonicalize_columns(df):
    rename_map = {}
    if 'ttl' in df.columns and 'sttl' not in df.columns:
        rename_map['ttl'] = 'sttl'
    if 'protocol' in df.columns and 'protocol_m' not in df.columns:
        rename_map['protocol'] = 'protocol_m'
    if 'Protocol' in df.columns and 'protocol_m' not in df.columns:
        rename_map['Protocol'] = 'protocol_m'
    if 'transport' in df.columns and 'protocol_m' not in df.columns:
        rename_map['transport'] = 'protocol_m'
    if 'label' in df.columns and 'Label' not in df.columns:
        rename_map['label'] = 'Label'
    if 'dataset_name' in df.columns and 'dataset' not in df.columns:
        rename_map['dataset_name'] = 'dataset'
    if rename_map:
        df = df.rename(columns=rename_map)
    return df


def apply_benign_undersampling(df, dataset_name, seed, enabled):
    if not enabled or dataset_name not in BENIGN_TARGET_COUNTS:
        return df

    benign_label, target_count = BENIGN_TARGET_COUNTS[dataset_name]
    if 'split' not in df.columns:
        benign_df = df[df['Label'] == benign_label]
        attack_df = df[df['Label'] != benign_label]
        if len(benign_df) <= target_count:
            logger.info('Benign under-sampling skipped for %s; current benign count %d <= target %d.', dataset_name, len(benign_df), target_count)
            return df
        logger.info('Under-sampling benign class for %s from %d to %d.', dataset_name, len(benign_df), target_count)
        sampled_benign = benign_df.sample(n=target_count, random_state=seed)
        balanced_df = pd.concat([attack_df, sampled_benign], ignore_index=True)
        return balanced_df.sample(frac=1.0, random_state=seed).reset_index(drop=True)

    train_df = df[df['split'] == 'train'].copy()
    test_df = df[df['split'] == 'test'].copy()
    benign_df = train_df[train_df['Label'] == benign_label]
    attack_train_df = train_df[train_df['Label'] != benign_label]

    if len(benign_df) <= target_count:
        logger.info('Benign under-sampling skipped for %s; current benign count %d <= target %d.', dataset_name, len(benign_df), target_count)
        return df

    logger.info(
        'Under-sampling benign training rows for %s from %d to %d while leaving the test split untouched.',
        dataset_name,
        len(benign_df),
        target_count,
    )
    sampled_benign = benign_df.sample(n=target_count, random_state=seed)
    balanced_train = pd.concat([attack_train_df, sampled_benign], ignore_index=True)
    balanced_train = balanced_train.sample(frac=1.0, random_state=seed).reset_index(drop=True)
    balanced_df = pd.concat([balanced_train, test_df], ignore_index=True)
    balanced_df = balanced_df.sample(frac=1.0, random_state=seed).reset_index(drop=True)
    return balanced_df


def maybe_cap_rows(df, max_rows, seed):
    if max_rows is None or len(df) <= max_rows:
        return df
    logger.info('Sampling up to %d rows for a smoke-sized run from %d rows while preserving split balance.', max_rows, len(df))
    if 'split' not in df.columns:
        return df.sample(n=max_rows, random_state=seed).reset_index(drop=True)

    sample_fraction = max_rows / len(df)
    sampled_parts = []
    for split_name, split_df in df.groupby('split'):
        target_rows = max(1, int(np.floor(len(split_df) * sample_fraction)))
        target_rows = min(len(split_df), target_rows)
        sampled_parts.append(split_df.sample(n=target_rows, random_state=seed))

    sampled_df = pd.concat(sampled_parts, ignore_index=False)
    return sampled_df.sample(frac=1.0, random_state=seed).reset_index(drop=True)


class PacketDataset(Dataset):
    def __init__(self, x_bytes, x_meta, y=None, feature_mean=None, feature_scale=None):
        self.x_bytes = x_bytes
        self.x_meta = x_meta
        self.y = y
        self.feature_mean = feature_mean
        self.feature_scale = feature_scale

    def __len__(self):
        return len(self.x_bytes)

    def __getitem__(self, idx):
        features = np.concatenate([self.x_bytes[idx].astype(np.float32), self.x_meta[idx].astype(np.float32)])
        if self.feature_mean is not None and self.feature_scale is not None:
            features = (features - self.feature_mean) / self.feature_scale

        feature_tensor = torch.from_numpy(features).float()
        if self.y is None:
            return (feature_tensor,)
        return feature_tensor, torch.tensor(self.y[idx], dtype=torch.long)


class PaperDNN(nn.Module):
    def __init__(self, input_dim, num_classes):
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(input_dim, 1024),
            nn.ReLU(),
            nn.Linear(1024, 512),
            nn.ReLU(),
            nn.Linear(512, num_classes),
        )

    def forward(self, x):
        return self.net(x)


class PaperCNNLSTM(nn.Module):
    def __init__(self, input_dim, num_classes):
        super().__init__()
        self.input_dim = input_dim
        self.conv = nn.Conv1d(in_channels=1, out_channels=64, kernel_size=3, padding=1)
        self.relu = nn.ReLU()
        self.pool = nn.MaxPool1d(kernel_size=2)
        self.bn = nn.BatchNorm1d(64)
        self.lstm = nn.LSTM(input_size=64, hidden_size=64, batch_first=True)
        self.fc = nn.Linear(64, num_classes)

    def forward(self, x):
        x = x.unsqueeze(1)
        x = self.conv(x)
        x = self.relu(x)
        x = self.pool(x)
        x = self.bn(x)
        x = x.permute(0, 2, 1)
        out, _ = self.lstm(x)
        return self.fc(out[:, -1, :])


class PyTorchWrapper:
    def __init__(self, model_class, input_dim, output_dim, device, seed, epochs=30, batch_size=128, lr=0.001, num_workers=0):
        self.device = device
        self.epochs = epochs
        self.batch_size = batch_size
        self.lr = lr
        self.seed = seed
        self.num_workers = num_workers
        if model_class == 'DNN':
            self.model = PaperDNN(input_dim, output_dim).to(self.device)
        elif model_class == 'CNN-LSTM':
            self.model = PaperCNNLSTM(input_dim, output_dim).to(self.device)
        else:
            raise ValueError(f'Unsupported model class: {model_class}')

    def fit(self, x_data, y):
        x_bytes, x_meta, feature_mean, feature_scale = x_data
        dataset = PacketDataset(x_bytes, x_meta, y, feature_mean, feature_scale)
        generator = torch.Generator()
        generator.manual_seed(self.seed)
        loader = DataLoader(
            dataset,
            batch_size=self.batch_size,
            shuffle=True,
            num_workers=self.num_workers,
            worker_init_fn=seed_worker,
            generator=generator,
        )

        criterion = nn.CrossEntropyLoss()
        optimizer = optim.Adam(self.model.parameters(), lr=self.lr)

        self.model.train()
        for epoch in range(1, self.epochs + 1):
            epoch_loss = 0.0
            for batch_x, batch_y in loader:
                batch_x = batch_x.to(self.device)
                batch_y = batch_y.to(self.device)
                optimizer.zero_grad()
                outputs = self.model(batch_x)
                loss = criterion(outputs, batch_y)
                loss.backward()
                optimizer.step()
                epoch_loss += loss.item()

            if epoch % 5 == 0 or epoch == 1:
                logger.info('  Epoch %d/%d - Loss: %.4f', epoch, self.epochs, epoch_loss / max(len(loader), 1))

    def predict(self, x_data):
        x_bytes, x_meta, feature_mean, feature_scale = x_data
        dataset = PacketDataset(x_bytes, x_meta, None, feature_mean, feature_scale)
        loader = DataLoader(dataset, batch_size=self.batch_size, shuffle=False, num_workers=self.num_workers)

        self.model.eval()
        all_preds = []
        with torch.no_grad():
            for (batch_x,) in loader:
                batch_x = batch_x.to(self.device)
                outputs = self.model(batch_x)
                all_preds.append(torch.argmax(outputs, dim=1).cpu().numpy())
        return np.concatenate(all_preds)


def fit_protocol_mapping(train_protocols):
    classes = sorted(pd.unique(train_protocols))
    return {protocol: idx for idx, protocol in enumerate(classes)}


def transform_protocols(protocols, mapping):
    return np.array([mapping.get(protocol, -1) for protocol in protocols], dtype=np.float32).reshape(-1, 1)


def fit_feature_scaler(x_bytes, x_meta, chunk_size=50000):
    scaler = StandardScaler()
    for start in range(0, len(x_bytes), chunk_size):
        end = start + chunk_size
        chunk = np.concatenate([x_bytes[start:end].astype(np.float32), x_meta[start:end].astype(np.float32)], axis=1)
        scaler.partial_fit(chunk)
    feature_mean = scaler.mean_.astype(np.float32)
    feature_scale = scaler.scale_.astype(np.float32)
    feature_scale[feature_scale == 0] = 1.0
    return feature_mean, feature_scale


def prepare_split(df, payload_cols, include_tabular=True):
    train_df = df[df['split'] == 'train'].copy()
    test_df = df[df['split'] == 'test'].copy()

    if train_df.empty or test_df.empty:
        raise ValueError('Grouped split produced an empty train or test partition.')

    label_encoder = LabelEncoder()
    y = label_encoder.fit_transform(df['Label'].astype(str))
    class_names = label_encoder.classes_
    train_mask = df['split'] == 'train'
    test_mask = df['split'] == 'test'
    y_train = y[train_mask.to_numpy()]
    y_test = y[test_mask.to_numpy()]

    x_b_train = train_df[payload_cols].to_numpy(dtype=np.uint8, copy=True)
    x_b_test = test_df[payload_cols].to_numpy(dtype=np.uint8, copy=True)
    x_m_train = train_df[['sttl', 'total_len', 't_delta']].to_numpy(dtype=np.float32, copy=True)
    x_m_test = test_df[['sttl', 'total_len', 't_delta']].to_numpy(dtype=np.float32, copy=True)
    proto_train = train_df['protocol_m'].astype(str).to_numpy()
    proto_test = test_df['protocol_m'].astype(str).to_numpy()

    protocol_mapping = fit_protocol_mapping(proto_train)
    proto_train_encoded = transform_protocols(proto_train, protocol_mapping)
    proto_test_encoded = transform_protocols(proto_test, protocol_mapping)

    x_m_train = np.concatenate([x_m_train, proto_train_encoded], axis=1).astype(np.float32)
    x_m_test = np.concatenate([x_m_test, proto_test_encoded], axis=1).astype(np.float32)

    feature_mean, feature_scale = fit_feature_scaler(x_b_train, x_m_train)

    x_train_deep = (x_b_train, x_m_train, feature_mean, feature_scale)
    x_test_deep = (x_b_test, x_m_test, feature_mean, feature_scale)

    x_train_tabular = None
    x_test_tabular = None
    if include_tabular:
        x_train_tabular = np.concatenate([x_b_train.astype(np.float32), x_m_train.astype(np.float32)], axis=1)
        x_test_tabular = np.concatenate([x_b_test.astype(np.float32), x_m_test.astype(np.float32)], axis=1)
        x_train_tabular = ((x_train_tabular - feature_mean) / feature_scale).astype(np.float32)
        x_test_tabular = ((x_test_tabular - feature_mean) / feature_scale).astype(np.float32)

    return {
        'deep_train': x_train_deep,
        'deep_test': x_test_deep,
        'tabular_train': x_train_tabular,
        'tabular_test': x_test_tabular,
        'y_train': y_train,
        'y_test': y_test,
        'class_names': class_names,
    }


def evaluate_model(model, x_train, x_test, y_train, y_test, class_names, model_name, dataset_name, benchmark_mode, selected_feature_count):
    logger.info('\n%s Evaluating %s %s', '=' * 20, model_name, '=' * 20)
    try:
        logger.info('Training %s...', model_name)
        model.fit(x_train, y_train)
        y_pred = model.predict(x_test)

        accuracy = accuracy_score(y_test, y_pred)
        logger.info('Accuracy: %.4f', accuracy)

        macro_p, macro_r, macro_f1, _ = precision_recall_fscore_support(
            y_test,
            y_pred,
            average='macro',
            zero_division=0,
        )
        weighted_p, weighted_r, weighted_f1, _ = precision_recall_fscore_support(
            y_test,
            y_pred,
            average='weighted',
            zero_division=0,
        )
        logger.info('Macro Precision/Recall/F1: %.4f / %.4f / %.4f', macro_p, macro_r, macro_f1)
        logger.info('Weighted Precision/Recall/F1: %.4f / %.4f / %.4f', weighted_p, weighted_r, weighted_f1)

        present_labels = np.unique(np.concatenate((y_test, y_pred)))
        target_names = [class_names[idx] for idx in present_labels]
        logger.info('\nClassification Report:')
        logger.info(
            classification_report(
                y_test,
                y_pred,
                labels=present_labels,
                target_names=target_names,
                zero_division=0,
                digits=4,
            )
        )
        return {
            'dataset': dataset_name,
            'benchmark_mode': benchmark_mode,
            'model': model_name,
            'selected_feature_count': selected_feature_count,
            'accuracy': accuracy,
            'macro_precision': macro_p,
            'macro_recall': macro_r,
            'macro_f1': macro_f1,
            'weighted_precision': weighted_p,
            'weighted_recall': weighted_r,
            'weighted_f1': weighted_f1,
            'status': 'ok',
            'error': '',
        }
    except Exception as exc:
        logger.exception('Model %s failed on %s', model_name, dataset_name)
        return {
            'dataset': dataset_name,
            'benchmark_mode': benchmark_mode,
            'model': model_name,
            'selected_feature_count': selected_feature_count,
            'accuracy': np.nan,
            'macro_precision': np.nan,
            'macro_recall': np.nan,
            'macro_f1': np.nan,
            'weighted_precision': np.nan,
            'weighted_recall': np.nan,
            'weighted_f1': np.nan,
            'status': 'failed',
            'error': str(exc),
        }


def build_models(args, benchmark_mode, input_dim, output_dim, device):
    models = []
    if benchmark_mode == 'payloadbyte_paper':
        models.extend(
            [
                ('Random Forest', RandomForestClassifier(n_estimators=100, random_state=args.seed, n_jobs=-1), 'tabular'),
                (
                    'Logistic Regression',
                    LogisticRegression(
                        max_iter=args.sklearn_logreg_max_iter,
                        random_state=args.seed,
                        solver='saga',
                        n_jobs=-1,
                    ),
                    'tabular',
                ),
                ('K-Nearest Neighbors', KNeighborsClassifier(n_neighbors=5, n_jobs=-1), 'tabular'),
                ('AdaBoost', AdaBoostClassifier(random_state=args.seed), 'tabular'),
                (
                    'MLPClassifier',
                    MLPClassifier(
                        hidden_layer_sizes=(100,),
                        max_iter=args.sklearn_mlp_max_iter,
                        random_state=args.seed,
                    ),
                    'tabular',
                ),
            ]
        )

    models.extend(
        [
            (
                'Baseline DNN',
                PyTorchWrapper(
                    model_class='DNN',
                    input_dim=input_dim,
                    output_dim=output_dim,
                    device=device,
                    seed=args.seed,
                    epochs=args.epochs,
                    batch_size=args.batch_size,
                    lr=args.lr,
                    num_workers=args.num_workers,
                ),
                'deep',
            ),
            (
                'Baseline CNN-LSTM',
                PyTorchWrapper(
                    model_class='CNN-LSTM',
                    input_dim=input_dim,
                    output_dim=output_dim,
                    device=device,
                    seed=args.seed,
                    epochs=args.epochs,
                    batch_size=args.batch_size,
                    lr=args.lr,
                    num_workers=args.num_workers,
                ),
                'deep',
            ),
        ]
    )
    return models


def run_dataset_experiment(df, payload_cols, args, dataset_name, device):
    logger.info('\n%s\nRunning Experiments: %s\n%s', '#' * 30, dataset_name, '#' * 30)
    logger.info('Starting rows: %d', len(df))

    group_col = resolve_group_column(df, args.group_col)
    manifest_in_path = derive_manifest_path(args.split_manifest_in, dataset_name)
    manifest_out_path = derive_manifest_path(args.split_manifest_out, dataset_name)
    df, manifest_df = split_dataframe_by_group(
        df,
        label_col='Label',
        group_col=group_col,
        test_size=args.test_size,
        random_state=args.seed,
        dataset_col='dataset',
        metadata_cols=('session_key', 'source_file', 'capture_date'),
        manifest_in_path=manifest_in_path,
        manifest_out_path=manifest_out_path,
    )
    train_group_count = int((manifest_df['split'] == 'train').sum())
    test_group_count = int((manifest_df['split'] == 'test').sum())
    logger.info(
        "Using grouped split on '%s': train_groups=%d | test_groups=%d",
        group_col,
        train_group_count,
        test_group_count,
    )

    df = apply_benign_undersampling(df, dataset_name, args.seed, not args.skip_benign_undersampling)
    df = maybe_cap_rows(df, args.max_rows_per_dataset, args.seed)

    class_counts = df['Label'].value_counts()
    if len(class_counts) < 2:
        logger.warning('Skipping %s because only one class remains after cleaning.', dataset_name)
        return []
    if class_counts.min() < 2:
        logger.warning('Skipping %s because at least one class has fewer than 2 rows after cleaning.', dataset_name)
        return []
    if df['split'].nunique() < 2:
        logger.warning('Skipping %s because under-sampling/capping removed one split partition.', dataset_name)
        return []

    split_data = prepare_split(df, payload_cols, include_tabular=args.benchmark_mode == 'payloadbyte_paper')
    y_train = split_data['y_train']
    y_test = split_data['y_test']
    class_names = split_data['class_names']
    logger.info('Training samples: %d | Test samples: %d', len(y_train), len(y_test))

    input_dim = len(payload_cols) + 4
    results = []
    for model_name, model, feature_kind in build_models(args, args.benchmark_mode, input_dim, len(class_names), device):
        if feature_kind == 'tabular':
            x_train = split_data['tabular_train']
            x_test = split_data['tabular_test']
        else:
            x_train = split_data['deep_train']
            x_test = split_data['deep_test']
        results.append(
            evaluate_model(
                model,
                x_train,
                x_test,
                y_train,
                y_test,
                class_names,
                model_name,
                dataset_name,
                args.benchmark_mode,
                input_dim,
            )
        )
    return results


def main():
    parser = argparse.ArgumentParser(description='Evaluate Payload-Byte-style packet features with paper baselines.')
    parser.add_argument('--input', '-i', required=True, help='Path to the packet feature CSV file.')
    parser.add_argument('--test_size', type=float, default=0.2, help='Test split proportion.')
    parser.add_argument('--seed', type=int, default=42, help='Random seed.')
    parser.add_argument('--epochs', type=int, default=30, help='Training epochs.')
    parser.add_argument('--batch_size', type=int, default=128, help='Mini-batch size.')
    parser.add_argument('--num_workers', type=int, default=0, help='PyTorch DataLoader worker count. Lower values reduce memory pressure.')
    parser.add_argument('--lr', type=float, default=0.001, help='Learning rate.')
    parser.add_argument('--payload_length', type=int, default=1500, help='Expected payload-byte width.')
    parser.add_argument('--mode', choices=('strict', 'extended'), default='strict', help='Strict aligns to the Payload-Byte repo/paper scope.')
    parser.add_argument(
        '--benchmark_mode',
        choices=('integrated', 'payloadbyte_paper'),
        default='payloadbyte_paper',
        help='Choose between the full Payload-Byte baseline suite and the lighter integrated deep-model benchmark.',
    )
    parser.add_argument('--datasets', nargs='*', choices=('CICIDS2017', 'UNSW-NB15', 'CICDDoS2019'))
    parser.add_argument('--group_col', default='flow_uid', help='Grouping column used to prevent train/test leakage.')
    parser.add_argument('--split_manifest_in', help='Optional precomputed group split manifest path.')
    parser.add_argument('--split_manifest_out', help='Optional path to save the generated group split manifest.')
    parser.add_argument('--skip_benign_undersampling', action='store_true', help='Disable the paper-style benign under-sampling step.')
    parser.add_argument('--max_rows_per_dataset', type=int, help='Optional cap for faster smoke tests.')
    parser.add_argument('--chunk_rows', type=int, default=200000, help='Chunk size used for low-memory CSV loading.')
    parser.add_argument('--all_datasets_only', action='store_true', help='Run only the combined ALL DATASETS experiment and skip per-dataset subsets.')
    parser.add_argument('--per_dataset_only', action='store_true', help='Skip the combined ALL DATASETS experiment and run only per-dataset subsets.')
    parser.add_argument('--sklearn_logreg_max_iter', type=int, default=200, help='Max iterations for the sklearn logistic regression baseline.')
    parser.add_argument('--sklearn_mlp_max_iter', type=int, default=200, help='Max iterations for the sklearn MLPClassifier baseline.')
    parser.add_argument('--results_csv', help='Optional CSV path for the model summary table.')
    parser.add_argument('--log_file', help='Path to save the evaluation log.')
    args = parser.parse_args()

    handlers = [logging.StreamHandler(sys.stdout)]
    if args.log_file:
        handlers.append(logging.FileHandler(args.log_file, mode='w'))
    logging.basicConfig(level=logging.INFO, format='%(message)s', handlers=handlers, force=True)

    set_seed(args.seed)
    if args.all_datasets_only and args.per_dataset_only:
        logger.error('[!] --all_datasets_only and --per_dataset_only are mutually exclusive.')
        sys.exit(1)

    strict_mode = args.mode == 'strict'
    if strict_mode and args.datasets and 'CICDDoS2019' in args.datasets:
        logger.info('CICDDoS2019 requested explicitly; switching to extended mode because it is outside the strict Payload-Byte scope.')
        strict_mode = False
    dataset_definitions = STRICT_DATASET_LABELS if strict_mode else EXTENDED_DATASET_LABELS

    selected_datasets = args.datasets
    if not selected_datasets:
        selected_datasets = ['CICIDS2017', 'UNSW-NB15'] if strict_mode else list(dataset_definitions.keys())
    elif strict_mode:
        selected_datasets = [dataset_name for dataset_name in selected_datasets if dataset_name in STRICT_DATASET_LABELS]

    df, payload_cols = load_data(
        args.input,
        args.payload_length,
        strict_mode,
        dataset_definitions,
        selected_datasets=selected_datasets,
        max_rows_per_dataset=args.max_rows_per_dataset,
        chunk_rows=args.chunk_rows,
        seed=args.seed,
    )
    if not args.max_rows_per_dataset:
        df = clean_dataframe(df, payload_cols, dataset_definitions, strict_mode, selected_datasets=selected_datasets)

    # Honor CUDA_VISIBLE_DEVICES / FLOWTRACE_DEVICE rather than pinning a GPU index.
    device = torch.device(
        os.environ.get(
            "FLOWTRACE_DEVICE", "cuda" if torch.cuda.is_available() else "cpu"
        )
    )
    logger.info('PyTorch device selected: %s', device)

    available_datasets = sorted(df['dataset'].unique().tolist())
    if strict_mode and 'CICDDoS2019' in available_datasets:
        logger.info('CICDDoS2019 rows are present in the input but are skipped in strict mode. Use --mode extended to evaluate them.')

    selected_df = df[df['dataset'].isin(selected_datasets)].copy()
    all_results = []
    if not args.per_dataset_only and not selected_df.empty:
        all_results.extend(run_dataset_experiment(selected_df, payload_cols, args, 'ALL DATASETS', device))

    if not args.all_datasets_only:
        for dataset_name in selected_datasets:
            subset = df[df['dataset'] == dataset_name].copy()
            if subset.empty:
                logger.info('No rows found for %s. Skipping.', dataset_name)
                continue
            all_results.extend(run_dataset_experiment(subset, payload_cols, args, dataset_name, device))

    if all_results:
        results_df = pd.DataFrame(all_results)
        summary_cols = [
            'dataset',
            'benchmark_mode',
            'model',
            'selected_feature_count',
            'accuracy',
            'macro_f1',
            'weighted_f1',
            'status',
        ]
        logger.info('\nSummary Table:')
        logger.info(results_df[summary_cols].to_string(index=False))
        if args.results_csv:
            os.makedirs(os.path.dirname(args.results_csv) or '.', exist_ok=True)
            results_df.to_csv(args.results_csv, index=False)
            logger.info('Saved results table to %s', args.results_csv)

    logger.info('\nPayload-byte evaluation complete.')


if __name__ == '__main__':
    main()
