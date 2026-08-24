import pandas as pd
import numpy as np
import argparse
import os
import sys
import logging
import re
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import AdaBoostClassifier, RandomForestClassifier
from sklearn.neighbors import KNeighborsClassifier
from sklearn.naive_bayes import GaussianNB
from sklearn.discriminant_analysis import QuadraticDiscriminantAnalysis
from sklearn.neural_network import MLPClassifier
from sklearn.metrics import classification_report, accuracy_score, precision_recall_fscore_support
from sklearn.impute import SimpleImputer
import torch
import torch.nn as nn
import torch.optim as optim
from torch.utils.data import DataLoader, TensorDataset

from metadata_utils import detect_dataset_name, normalize_dataset_name
from split_utils import derive_manifest_path, resolve_group_column, split_dataframe_by_group

logger = logging.getLogger(__name__)

DATASET_LABEL_GROUPS = {
    'CICIDS2017': {
        'dos_hulk', 'portscan', 'dos_goldeneye', 'dos_slowloris', 'dos_slowhttptest',
        'ssh_patator', 'bot', 'ftp_patator', 'web_bruteforce', 'web_xss',
        'infiltration', 'web_sql_injection', 'ddos_http_flood', 'heartbleed',
        'benign_generic',
    },
    'CICDDoS2019': {
        'ddos_snmp_reflection', 'ddos_dns_reflection', 'ddos_tftp_reflection',
        'ddos_netbios_reflection', 'ddos_syn_flood', 'ddos_ldap_reflection',
        'ddos_mssql_reflection', 'ddos_udp_reflection', 'ddos_ssdp_reflection',
        'ddos_ntp_reflection', 'ddos_udp_lag', 'ddos_http_flood', 'ddos_udp_flood',
        'ddos_portmap_reflection', 'ddos_web_generic', 'benign_generic',
    },
    'UNSW-NB15': {
        'attack_generic', 'attack_exploits', 'attack_fuzzers', 'reconnaissance',
        'dos_generic', 'attack_shellcode', 'attack_analysis', 'attack_backdoor',
        'attack_worms', 'benign_generic',
    },
}

NON_FEATURE_COLUMNS = {
    'Label',
    'label',
    'dataset',
    'split',
    'group_size',
    'flow_uid',
    'session_key',
    'source_file',
    'capture_date',
    'transport',
    'flow_start_ts',
    'flow_end_ts',
    'packet_count',
    'Flow ID',
    'Source IP',
    'Source Port',
    'Destination IP',
    'Destination Port',
    'Protocol',
    'Timestamp',
    'Session ID',
    'SimillarHTTP',
    'Unnamed: 0',
    'Inbound',
    'srcip',
    'sport',
    'dstip',
    'dsport',
    'proto',
    'stime',
    'ltime',
    'attack_cat',
    'baseline_group_id',
    'baseline_row_id',
}


def normalize_column_name(value):
    return re.sub(r'\s+', ' ', str(value)).strip()


def normalize_label_text(value):
    text = str(value).strip().lower()
    text = text.replace('–', '-').replace('—', '-')
    text = re.sub(r'\s+', ' ', text)
    return text


def ensure_baseline_group_columns(df):
    df = df.copy()

    if 'flow_uid' in df.columns or 'Flow ID' in df.columns or 'session_key' in df.columns:
        return df

    unsw_group_cols = ['srcip', 'sport', 'dstip', 'dsport', 'proto', 'stime', 'ltime']
    if all(column_name in df.columns for column_name in unsw_group_cols):
        group_df = df[unsw_group_cols].fillna('').astype(str)
        df['baseline_group_id'] = group_df.agg('|'.join, axis=1)
    else:
        df['baseline_row_id'] = np.arange(len(df), dtype=np.int64)

    return df


def load_data(csv_path):
    logger.info(f"Loading data from {csv_path}...")
    if not os.path.exists(csv_path):
        logger.error(f"[!] File not found: {csv_path}")
        sys.exit(1)
    
    df = pd.read_csv(csv_path)
    df.columns = [normalize_column_name(column_name) for column_name in df.columns]

    if 'dataset' not in df.columns:
        dataset_name = detect_dataset_name(csv_path)
        if dataset_name != 'unknown':
            df['dataset'] = dataset_name

    df = ensure_baseline_group_columns(df)
    logger.info(f"Data loaded. Shape: {df.shape}")
    logger.info(f"Columns: {df.columns.tolist()}")
    return df

def clean_and_map_labels(df):
    logger.info("Cleaning and mapping labels...")

    if 'Label' not in df.columns and 'attack_cat' in df.columns:
        df = df.rename(columns={'attack_cat': 'Label'})
    elif 'Label' not in df.columns and 'label' in df.columns and df['label'].dtype == object:
        df = df.rename(columns={'label': 'Label'})

    if 'Label' not in df.columns:
        logger.error("[!] 'Label' column not found. Cannot proceed.")
        sys.exit(1)

    logger.info("Columns available after normalization: %s", df.columns.tolist())

    df['Label'] = df['Label'].map(normalize_label_text)

    LABEL_TO_INTENT = {
        # CIC-IDS-2017 Labels
        "benign": "benign_generic",
        "ddos": "ddos_generic_http", 
        "dos hulk": "dos_hulk",
        "dos goldeneye": "dos_goldeneye",
        "dos slowloris": "dos_slowloris",
        "dos slowhttptest": "dos_slowhttptest",
        "portscan": "portscan",
        "web attack - brute force": "web_bruteforce",
        "web attack - xss": "web_xss",
        "ssh-patator": "ssh_patator",
        "ftp-patator": "ftp_patator",
        "bot": "bot",
        "web attack - sql injection": "web_sql_injection",
        "infiltration": "infiltration",
        "heartbleed": "heartbleed",

        # CIC-DDoS-2019 Labels
        "syn": "ddos_syn_flood",
        "udp": "ddos_udp_flood",
        "udplag": "ddos_udp_lag",
        "udp-lag": "ddos_udp_lag",
        "tftp": "ddos_tftp_reflection",
        "mssql": "ddos_mssql_reflection",
        "ldap": "ddos_ldap_reflection",
        "netbios": "ddos_netbios_reflection",
        "portmap": "ddos_portmap_reflection",
        "webddos": "ddos_web_generic",
        "drdos_dns": "ddos_dns_reflection",
        "drdos_ldap": "ddos_ldap_reflection",
        "drdos_mssql": "ddos_mssql_reflection",
        "drdos_netbios": "ddos_netbios_reflection",
        "drdos_ntp": "ddos_ntp_reflection",
        "drdos_snmp": "ddos_snmp_reflection",
        "drdos_ssdp": "ddos_ssdp_reflection",
        "drdos_udp": "ddos_udp_reflection",

        # UNSW-NB15 Labels
        "normal": "benign_generic",
        "fuzzers": "attack_fuzzers",
        "analysis": "attack_analysis",
        "backdoor": "attack_backdoor",
        "dos": "dos_generic",
        "backdoors": "attack_backdoor",
        "exploits": "attack_exploits",
        "generic": "attack_generic",
        "reconnaissance": "reconnaissance",
        "reconnaissance ": "reconnaissance",
        "shellcode": "attack_shellcode",
        "worms": "attack_worms",
    }

    # Apply mapping
    df['Label'] = df['Label'].map(LABEL_TO_INTENT).fillna(df['Label'])

    # Consolidate HTTP flood labels
    http_flood_labels = ['ddos_web_generic', 'ddos_generic_http']
    mask = df['Label'].isin(http_flood_labels)
    consolidated_count = mask.sum()
    if consolidated_count > 0:
        df.loc[mask, 'Label'] = 'ddos_http_flood'
        logger.info(f"Consolidated {consolidated_count} flows into 'ddos_http_flood'.")

    # Remove rows with missing or unusable labels
    df = df.dropna(subset=['Label'])
    df = df[df['Label'] != 'nan']
    
    return df


def infer_dataset_from_label(label):
    for dataset_name, labels in DATASET_LABEL_GROUPS.items():
        if label in labels:
            return dataset_name
    return 'unknown'


def ensure_dataset_column(df):
    df = df.copy()

    if 'dataset' in df.columns:
        df['dataset'] = df['dataset'].astype(str).map(normalize_dataset_name)
    else:
        df['dataset'] = 'unknown'

    unknown_mask = df['dataset'] == 'unknown'
    if unknown_mask.any():
        df.loc[unknown_mask, 'dataset'] = df.loc[unknown_mask, 'Label'].map(infer_dataset_from_label)

    return df


def get_feature_columns(df):
    feature_columns = [column_name for column_name in df.columns if column_name not in NON_FEATURE_COLUMNS]
    if not feature_columns:
        raise ValueError('No feature columns remain after dropping metadata columns.')
    return feature_columns


def split_feature_columns(train_df, test_df, feature_columns):
    numeric_columns = []
    categorical_columns = []

    for column_name in feature_columns:
        train_series = train_df[column_name]
        test_series = test_df[column_name]
        numeric_train = pd.to_numeric(train_series, errors='coerce')
        numeric_test = pd.to_numeric(test_series, errors='coerce')
        non_null_count = train_series.notna().sum()
        numeric_count = numeric_train.notna().sum()
        numeric_ratio = 1.0 if non_null_count == 0 else numeric_count / non_null_count

        if pd.api.types.is_numeric_dtype(train_series) or numeric_ratio >= 0.95:
            numeric_columns.append(column_name)
            train_df[column_name] = numeric_train
            test_df[column_name] = numeric_test
        else:
            categorical_columns.append(column_name)

    return train_df, test_df, numeric_columns, categorical_columns


def encode_categorical_features(train_df, test_df, categorical_columns):
    if not categorical_columns:
        return pd.DataFrame(index=train_df.index), pd.DataFrame(index=test_df.index)

    train_cat = train_df[categorical_columns].fillna('__nan__').astype(str)
    test_cat = test_df[categorical_columns].fillna('__nan__').astype(str)
    train_encoded = pd.get_dummies(train_cat, columns=categorical_columns, dummy_na=False)
    test_encoded = pd.get_dummies(test_cat, columns=categorical_columns, dummy_na=False)
    test_encoded = test_encoded.reindex(columns=train_encoded.columns, fill_value=0)
    return train_encoded, test_encoded


def select_paper_like_features(X_train, X_test, y_train, feature_columns, top_k, seed):
    if top_k is None or top_k <= 0 or top_k >= len(feature_columns):
        return X_train, X_test, feature_columns

    selector = RandomForestClassifier(
        n_estimators=200,
        random_state=seed,
        n_jobs=-1,
    )
    selector.fit(X_train, y_train)
    importances = selector.feature_importances_
    selected_idx = np.argsort(importances)[::-1][:top_k]
    selected_idx.sort()
    selected_features = [feature_columns[idx] for idx in selected_idx]
    logger.info(
        "Paper-like feature selection kept %d/%d features. Top features: %s",
        len(selected_features),
        len(feature_columns),
        ", ".join(selected_features[: min(10, len(selected_features))]),
    )
    return X_train[:, selected_idx], X_test[:, selected_idx], selected_features


def prepare_features(df, benchmark_mode, paper_top_k_features, seed):
    train_df = df[df['split'] == 'train'].copy()
    test_df = df[df['split'] == 'test'].copy()

    logger.info(
        "Preparing features from grouped split: train=%d rows | test=%d rows",
        len(train_df),
        len(test_df),
    )

    if train_df.empty or test_df.empty:
        raise ValueError('Grouped split produced an empty train or test partition.')

    le = LabelEncoder()
    le.fit(df['Label'].astype(str))
    y_train = le.transform(train_df['Label'].astype(str))
    y_test = le.transform(test_df['Label'].astype(str))
    class_names = le.classes_
    logger.info(f"Classes found: {class_names}")
    logger.info("Label Mapping:")
    for i, name in enumerate(class_names):
        logger.info(f"  {i}: {name}")

    feature_columns = get_feature_columns(df)
    X_train = train_df[feature_columns].copy()
    X_test = test_df[feature_columns].copy()
    X_train, X_test, numeric_columns, categorical_columns = split_feature_columns(X_train, X_test, feature_columns)

    X_train_num = X_train[numeric_columns].replace([np.inf, -np.inf], np.nan) if numeric_columns else pd.DataFrame(index=X_train.index)
    X_test_num = X_test[numeric_columns].replace([np.inf, -np.inf], np.nan) if numeric_columns else pd.DataFrame(index=X_test.index)
    X_train_cat, X_test_cat = encode_categorical_features(X_train, X_test, categorical_columns)

    X_train = pd.concat([X_train_num, X_train_cat], axis=1)
    X_test = pd.concat([X_test_num, X_test_cat], axis=1)

    if X_train.empty or X_test.empty:
        raise ValueError('Feature preparation produced an empty design matrix.')

    combined_feature_columns = X_train.columns.tolist()
    logger.info(
        "Prepared %d numeric and %d categorical source columns (%d final features).",
        len(numeric_columns),
        len(categorical_columns),
        len(combined_feature_columns),
    )

    imputer = SimpleImputer(strategy='mean')
    X_train_imputed = imputer.fit_transform(X_train)
    X_test_imputed = imputer.transform(X_test)

    selected_features = combined_feature_columns
    if benchmark_mode == 'cicflowmeter_paper_like':
        X_train_imputed, X_test_imputed, selected_features = select_paper_like_features(
            X_train_imputed,
            X_test_imputed,
            y_train,
            combined_feature_columns,
            paper_top_k_features,
            seed,
        )
    
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train_imputed)
    X_test_scaled = scaler.transform(X_test_imputed)
    
    return X_train_scaled, X_test_scaled, y_train, y_test, class_names, selected_features

class MLP(nn.Module):
    def __init__(self, input_dim, num_classes):
        super(MLP, self).__init__()
        self.model = nn.Sequential(
            ### UNSW_ALL
            nn.Linear(input_dim, 512),
            nn.ReLU(),
            nn.Dropout(0.05),
            nn.Linear(512, 256),
            nn.ReLU(),
            nn.Dropout(0.05),
            nn.Linear(256, 256),
            nn.ReLU(),
            nn.Dropout(0.05),
            nn.Linear(256, 512),
            nn.ReLU(),
            nn.Dropout(0.05),
            nn.Linear(512, num_classes)
        )

    def forward(self, x):
        out = self.model(x)
        if torch.isnan(out).any():
            raise ValueError("❌ NaN detected in model output!")
        return out

class PyTorchMLP:
    def __init__(self, input_dim, output_dim, device, epochs=50, batch_size=1024, lr=0.001):
        self.input_dim = input_dim
        self.output_dim = output_dim
        self.device = device
        self.epochs = epochs
        self.batch_size = batch_size
        self.lr = lr
        self.model = None

    def fit(self, X, y):
        # Build model
        self.model = MLP(self.input_dim, self.output_dim).to(self.device)
        
        criterion = nn.CrossEntropyLoss()
        optimizer = optim.Adam(self.model.parameters(), lr=self.lr)
        
        # Prepare data
        X_tensor = torch.tensor(X, dtype=torch.float32)
        y_tensor = torch.tensor(y, dtype=torch.long)
        dataset = TensorDataset(X_tensor, y_tensor)
        loader = DataLoader(dataset, batch_size=self.batch_size, shuffle=True)
        
        self.model.train()
        for epoch in range(self.epochs):
            for batch_X, batch_y in loader:
                batch_X, batch_y = batch_X.to(self.device), batch_y.to(self.device)
                optimizer.zero_grad()
                outputs = self.model(batch_X)
                loss = criterion(outputs, batch_y)
                loss.backward()
                optimizer.step()
                
    def predict(self, X):
        self.model.eval()
        X_tensor = torch.tensor(X, dtype=torch.float32)
        # Process in batches to avoid OOM on large test sets
        loader = DataLoader(TensorDataset(X_tensor), batch_size=self.batch_size, shuffle=False)
        
        all_preds = []
        with torch.no_grad():
            for batch_X, in loader:
                batch_X = batch_X.to(self.device)
                outputs = self.model(batch_X)
                _, predicted = torch.max(outputs, 1)
                all_preds.append(predicted.cpu().numpy())
        
        return np.concatenate(all_preds)

def evaluate_model(model, X_train, X_test, y_train, y_test, class_names, model_name, dataset_name, benchmark_mode, selected_feature_count):
    logger.info(f"\n{'='*20} Evaluating {model_name} {'='*20}")
    
    try:
        logger.info(f"Training {model_name} on {dataset_name}...")
        model.fit(X_train, y_train)
        y_pred = model.predict(X_test)

        acc = accuracy_score(y_test, y_pred)
        logger.info(f"Accuracy: {acc:.4f}")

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
        logger.info("Macro Precision/Recall/F1: %.4f / %.4f / %.4f", macro_p, macro_r, macro_f1)
        logger.info("Weighted Precision/Recall/F1: %.4f / %.4f / %.4f", weighted_p, weighted_r, weighted_f1)
        
        logger.info("\nClassification Report:")
        logger.info(
            classification_report(
                y_test,
                y_pred,
                labels=np.arange(len(class_names)),
                target_names=class_names,
                zero_division=0,
                digits=4,
            )
        )
        return {
            'dataset': dataset_name,
            'benchmark_mode': benchmark_mode,
            'model': model_name,
            'selected_feature_count': selected_feature_count,
            'accuracy': acc,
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
        logger.exception("Model %s failed on %s", model_name, dataset_name)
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


def build_models(args, benchmark_mode, input_dim, class_names):
    if benchmark_mode == 'cicflowmeter_paper_like':
        return [
            ("K-Nearest Neighbors", KNeighborsClassifier(n_neighbors=5, n_jobs=-1)),
            ("Random Forest", RandomForestClassifier(n_estimators=100, random_state=args.seed, n_jobs=-1)),
            ("ID3 (Decision Tree, entropy)", DecisionTreeClassifier(criterion='entropy', random_state=args.seed)),
            ("AdaBoost", AdaBoostClassifier(random_state=args.seed)),
            (
                "MLPClassifier",
                MLPClassifier(
                    hidden_layer_sizes=(100,),
                    max_iter=args.sklearn_mlp_max_iter,
                    random_state=args.seed,
                ),
            ),
            ("Gaussian Naive Bayes", GaussianNB()),
            ("Quadratic Discriminant Analysis", QuadraticDiscriminantAnalysis(reg_param=args.qda_reg_param)),
        ]

    # Honor CUDA_VISIBLE_DEVICES / FLOWTRACE_DEVICE rather than pinning a GPU index.
    device = torch.device(
        os.environ.get(
            "FLOWTRACE_DEVICE", "cuda" if torch.cuda.is_available() else "cpu"
        )
    )
    logger.info(f"DNN Device: {device}")

    return [
        ("Decision Tree", DecisionTreeClassifier(random_state=args.seed)),
        ("Random Forest", RandomForestClassifier(n_estimators=100, random_state=args.seed, n_jobs=-1)),
        (
            "DNN (PyTorch GPU)",
            PyTorchMLP(
                input_dim=input_dim,
                output_dim=len(class_names),
                device=device,
                epochs=50,
                batch_size=1024,
            ),
        ),
        ("K-Nearest Neighbors", KNeighborsClassifier(n_neighbors=5, n_jobs=-1)),
    ]

def run_experiments(X, y, class_names, args, dataset_name):
    logger.info(f"\n{'#'*30}\nRunning Experiments: {dataset_name}\n{'#'*30}")

    group_col = resolve_group_column(X, args.group_col)
    manifest_in_path = derive_manifest_path(args.split_manifest_in, dataset_name)
    manifest_out_path = derive_manifest_path(args.split_manifest_out, dataset_name)
    split_df, manifest_df = split_dataframe_by_group(
        X,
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

    X_train, X_test, y_train, y_test, class_names, selected_features = prepare_features(
        split_df,
        benchmark_mode=args.benchmark_mode,
        paper_top_k_features=args.paper_top_k_features,
        seed=args.seed,
    )
    logger.info(f"Training samples: {X_train.shape[0]}, Test samples: {X_test.shape[0]}")
    results = []
    for model_name, model in build_models(args, args.benchmark_mode, X_train.shape[1], class_names):
        results.append(
            evaluate_model(
                model,
                X_train,
                X_test,
                y_train,
                y_test,
                class_names,
                model_name,
                dataset_name,
                args.benchmark_mode,
                len(selected_features),
            )
        )
    return results

def main():
    parser = argparse.ArgumentParser(description="Evaluate ML models on Flow Features CSV.")
    parser.add_argument("--input", "-i", required=True, help="Path to the combined features CSV file.")
    parser.add_argument("--test_size", type=float, default=0.2, help="Proportion of dataset to include in the test split.")
    parser.add_argument("--seed", type=int, default=42, help="Random seed.")
    parser.add_argument(
        "--benchmark_mode",
        choices=("integrated", "cicflowmeter_paper_like"),
        default="integrated",
        help="Choose between the broader integrated benchmark and a CICFlowMeter-style classical baseline set.",
    )
    parser.add_argument("--group_col", default="flow_uid", help="Grouping column used to prevent train/test leakage.")
    parser.add_argument("--split_manifest_in", help="Optional precomputed group split manifest path.")
    parser.add_argument("--split_manifest_out", help="Optional path to save the generated group split manifest.")
    parser.add_argument("--paper_top_k_features", type=int, default=25, help="Top-k RF-selected features used in cicflowmeter_paper_like mode.")
    parser.add_argument("--sklearn_mlp_max_iter", type=int, default=200, help="Max iterations for the sklearn MLPClassifier baseline.")
    parser.add_argument("--qda_reg_param", type=float, default=0.01, help="Small regularization for QDA numerical stability.")
    parser.add_argument("--results_csv", help="Optional CSV path for the model summary table.")
    parser.add_argument("--log_file", help="Path to save the evaluation log.")
    parser.add_argument("--all_datasets_only", action="store_true", help="Run only the combined ALL DATASETS experiment and skip per-dataset subsets.")
    args = parser.parse_args()

    handlers = [logging.StreamHandler(sys.stdout)]
    if args.log_file:
        handlers.append(logging.FileHandler(args.log_file))
    
    logging.basicConfig(
        level=logging.INFO,
        format='%(message)s',
        handlers=handlers
    )

    if args.log_file:
        logger.info(f"Logging output to {args.log_file}")

    # Load and Clean Labels
    df = load_data(args.input)
    df = clean_and_map_labels(df)
    df = ensure_dataset_column(df)
    all_results = []
    dataset_names = sorted(dataset_name for dataset_name in df['dataset'].dropna().unique() if dataset_name != 'unknown')
    if len(dataset_names) <= 1:
        single_name = dataset_names[0] if dataset_names else "ALL DATASETS"
        all_results.extend(run_experiments(df.copy(), None, None, args, single_name))
    else:
        all_results.extend(run_experiments(df.copy(), None, None, args, "ALL DATASETS"))

        if not args.all_datasets_only:
            for ds_name in dataset_names:
                logger.info(f"\nProcessing subset: {ds_name}")
                sub_df = df[df['dataset'] == ds_name].copy()

                if sub_df.empty:
                    logger.info(f"No data found for {ds_name}. Skipping.")
                    continue

                logger.info(f"Subset {ds_name}: {len(sub_df)} samples.")
                all_results.extend(run_experiments(sub_df, None, None, args, ds_name))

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
        logger.info("\nSummary Table:")
        logger.info(results_df[summary_cols].to_string(index=False))
        if args.results_csv:
            os.makedirs(os.path.dirname(args.results_csv) or ".", exist_ok=True)
            results_df.to_csv(args.results_csv, index=False)
            logger.info("Saved results table to %s", args.results_csv)

    logger.info("\nEvaluation Complete.")

if __name__ == "__main__":
    main()
