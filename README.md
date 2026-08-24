# FlowTrace-IDB

**An Integrated Benchmark for Network Intrusion Detection with Flow, Packet, and
Label Alignment**

Public network intrusion detection benchmarks usually ship labeled traffic as
flow-level CSV files while omitting the explicit link between a flow record and
the packets it was built from. Even when raw PCAPs are released separately, that
disconnect limits traceability, reproducibility, and independent verification of
how flows were constructed and how labels were assigned.

FlowTrace-IDB is an auditable flow–packet benchmark that stores packets, flows,
protocol metadata, timing information, and attack labels in a unified schema, so
every labeled classification instance can be inspected down to its packet
sequence. Its construction pipeline reconstructs flows from raw PCAPs, applies
corrected TCP flow splitting and label-consistency filtering to reduce
packet-to-flow and label-to-flow ambiguity, and integrates **CICIDS2017**,
**UNSW-NB15**, and **CICDDoS2019** under one schema.

This repository contains the complete construction and evaluation code for the
paper, plus the result tables and figures it reports.

## Contents

- [FlowTrace-IDB](#flowtrace-idb)
  - [Contents](#contents)
  - [What is in this repository](#what-is-in-this-repository)
  - [Construction in brief](#construction-in-brief)
  - [Installation](#installation)
  - [Getting the data](#getting-the-data)
    - [Step 1 — Put the files here](#step-1--put-the-files-here)
    - [Step 2 — Verify placement](#step-2--verify-placement)
    - [Retained benchmark size](#retained-benchmark-size)
  - [Configuration](#configuration)
  - [Quick start](#quick-start)
    - [What to expect](#what-to-expect)
  - [Using FlowTrace-IDB for your own task](#using-flowtrace-idb-for-your-own-task)
    - [Load flows](#load-flows)
    - [Build your own per-flow features](#build-your-own-per-flow-features)
    - [Work with a subset](#work-with-a-subset)
    - [Reach the raw packet evidence](#reach-the-raw-packet-evidence)
    - [Reuse the pipeline pieces](#reuse-the-pipeline-pieces)
  - [Results](#results)
- [Part 1 — Data reference](#part-1--data-reference)
  - [1.1 SQLite: `sessions` table](#11-sqlite-sessions-table)
  - [1.2 SQLite: `flow_ids` table](#12-sqlite-flow_ids-table)
  - [1.3 `unique_keys.pkl`](#13-unique_keyspkl)
  - [1.4 Labeled packet-backed PKL files](#14-labeled-packet-backed-pkl-files)
    - [Per-packet columns](#per-packet-columns)
    - [Field notes](#field-notes)
  - [1.5 Identifiers added downstream](#15-identifiers-added-downstream)
- [Part 2 — Reproducing the experiments](#part-2--reproducing-the-experiments)
  - [2.1 Construction stages](#21-construction-stages)
    - [Stage 1: Build the packet-session databases](#stage-1-build-the-packet-session-databases)
    - [Stage 2: Insert public flow labels and unique keys](#stage-2-insert-public-flow-labels-and-unique-keys)
    - [Stage 3: Build the labeled packet-backed PKL files](#stage-3-build-the-labeled-packet-backed-pkl-files)
  - [2.2 Benchmark statistics and figures](#22-benchmark-statistics-and-figures)
  - [2.3 E0: Derive the two feature views](#23-e0-derive-the-two-feature-views)
  - [2.4 E1: Flow-based comparison (Table I, flow rows)](#24-e1-flow-based-comparison-table-i-flow-rows)
    - [E1.1: Cap the public CICDDoS2019 flow CSV](#e11-cap-the-public-cicddos2019-flow-csv)
    - [E1.2: Build label-matched public flow CSVs](#e12-build-label-matched-public-flow-csvs)
    - [E1.3: Evaluate the label-matched public flow baselines](#e13-evaluate-the-label-matched-public-flow-baselines)
    - [E1.4: Evaluate the FlowTrace-IDB flow view](#e14-evaluate-the-flowtrace-idb-flow-view)
  - [2.5 E2: Payload-byte comparison (Table I payload rows, Table II)](#25-e2-payload-byte-comparison-table-i-payload-rows-table-ii)
    - [E2.1: Regenerate balanced public payload-byte CSVs](#e21-regenerate-balanced-public-payload-byte-csvs)
    - [E2.2: Filter the public payload CSVs to the FlowTrace-IDB label set](#e22-filter-the-public-payload-csvs-to-the-flowtrace-idb-label-set)
    - [E2.3: Evaluate the label-matched public payload-byte baselines](#e23-evaluate-the-label-matched-public-payload-byte-baselines)
    - [E2.4: Evaluate the FlowTrace-IDB payload-byte view](#e24-evaluate-the-flowtrace-idb-payload-byte-view)
  - [2.6 E3: Flow-construction and label-consistency audit (Table III)](#26-e3-flow-construction-and-label-consistency-audit-table-iii)
  - [2.7 Sanity checks and reading the tables](#27-sanity-checks-and-reading-the-tables)
  - [Citation](#citation)
  - [License](#license)
  - [Acknowledgment](#acknowledgment)

---

## What is in this repository

```text
config.py                     Single source of truth for every path (see "Configuration")
db_creation/                  Stage 1: raw PCAPs -> packet-session SQLite database
data_process/                 Stages 2-3: public labels -> flow_ids, then labeled packet-backed flows
  CICIDS2017/ UNSW15/ CICDDOS2019/   Per-dataset pipelines
  unified_data_preprocess.py         All three pipelines behind one entry point
utils/                        Packet parsing, TCP session splitting, CICFlowMeter-style features
eval/                         Feature extraction, baselines, model evaluation, audit, figures
results/                      Result tables and figures reported in the paper
data/                         Empty placeholder — put the downloaded benchmark files here
```

The benchmark data itself is distributed separately — see
[Getting the data](#getting-the-data).

## Construction in brief

```text
raw PCAPs ──► packet-session store ──► candidate flow objects ──► label-consistency
              (direction-invariant       (corrected TCP splitting,     filtering
               session keys, packets      labeled UDP time windows)         │
               stored compressed)                                          ▼
                                                          labeled FlowTrace-IDB flows
                                                             │                │
                                                   flow-level view      payload-byte view
```

1. **Packet session store.** Packets are grouped by a direction-invariant key:
   the two endpoint tuples `(s_ip, s_p, d_ip, d_p)` and `(d_ip, d_p, s_ip, s_p)`
   are ordered lexicographically, so both directions of a conversation map to
   one stored session. This layer is built *before* labels are assigned, which
   makes it reusable across all three source datasets.
2. **Corrected flow reconstruction.** A bidirectional endpoint key alone does
   not identify a single flow — the same TCP tuple gets reused over time.
   Algorithm 1 in the paper separates observed TCP flow segments using idle
   timeouts (tau = 60 s), SYN-without-ACK endpoint reuse, RST/FIN/ACK teardown
   behavior, and orphan-segment merging (gamma = 5 s), without assuming every
   reconstructed flow is a complete connection. UDP is handled with labeled time
   intervals, because it has no connection-control flags.
3. **Label-consistency filtering.** A reconstructed flow is retained only when
   its candidate public labels do not conflict. Public rows that match no packet
   session, reconstructions with no recovered packets, and packet intervals with
   conflicting labels are all removed rather than guessed at.
4. **Two feature views.** Flow-level (CICFlowMeter-style) and payload-byte
   (fixed-length 1500-byte vectors) features are derived from the *same*
   retained objects, so the two representations can be compared on matched
   samples under one train/test split.

## Installation

```bash
git clone <repository-url>
cd FlowTrace-IDB
pip install -r requirements.txt
```

Python 3.11 is what the released results were produced with. `scapy` is needed
only for the construction stages; `torch` only for the neural payload-byte
baselines.

## Getting the data

You do not need the raw PCAPs. Two levels of artifact are released as a
download; **the PKL files alone are enough for everything in the paper.** [DOWNLOAD THE DATA](https://shorturl.at/AcVjt)

| Artifact | Size | Needed for |
| --- | --- | --- |
| Labeled packet-backed PKL files (6 files) | ~16 GB | Every experiment, and any use of the benchmark for your own work |
| Packet-session SQLite databases (3 files) | ~82 GB | Rebuilding the benchmark, or inspecting packet evidence that filtering discarded |

### Step 1 — Put the files here

The repository ships an empty `data/` directory for exactly this. Drop the
downloaded files into it, keeping the names they came with (`data/README.md`
repeats these instructions for anyone who opens that folder first):

```text
data/
  CICIDS2017/
    cicids_session.db                              3.6 GB   (optional)
    packets_labeled/tcp_flows_payload1500.pkl      3.8 GB
    packets_labeled/udp_flows_payload1500.pkl     16.0 MB
  UNSW-NB15/
    unsw_session.db                               16.3 GB   (optional)
    packets_labeled/tcp_flows_payload1500.pkl      4.6 GB
    packets_labeled/udp_flows_payload1500.pkl     57.3 MB
  CICDDoS2019/
    cicddos_session.db                            62.0 GB   (optional)
    packets_labeled/tcp_flows_payload1500.pkl      1.2 GB
    packets_labeled/udp_flows_payload1500.pkl      6.6 GB
```

If the files live somewhere else already — another disk, a shared mount — do not
copy them. Point one variable at their parent directory instead:

```bash
export FLOWTRACE_DATA_ROOT=/path/to/where/you/put/them
```

Downloading only one dataset is fine; anything you have will work, and the
scripts skip what is missing.

### Step 2 — Verify placement

```bash
python config.py
```

This prints every path the scripts will use, marks each file `[OK]` or blank,
and tells you what you can run. When everything is in place it ends with:

```text
labeled flow files : 6/6 present
session databases  : 3/3 present

Ready to run every experiment in the paper.
  Next: python eval/extract_flow_features.py
```

If a file shows as missing, the printed path is exactly where the code expects
it — either move the file there or set the matching `FLOWTRACE_*` variable from
the [Configuration](#configuration) section. Renaming is not required: if the
canonical `<transport>_flows_payload1500.pkl` is absent, any single
`<transport>_*payload1500*.pkl` in the directory is picked up automatically.

### Retained benchmark size

| Dataset | Transport | Flows | Packets |
| --- | --- | --- | --- |
| CICIDS2017 | TCP | 337,937 | 4,857,256 |
| CICIDS2017 | UDP | 9,729 | 36,723 |
| UNSW-NB15 | TCP | 61,836 | 5,012,241 |
| UNSW-NB15 | UDP | 37,850 | 134,497 |
| CICDDoS2019 | TCP | 220,756 | 1,816,483 |
| CICDDoS2019 | UDP | 1,026,677 | 9,126,536 |

To rebuild from scratch instead, obtain CICIDS2017, UNSW-NB15, and CICDDoS2019
from their original providers and follow the construction stages in
[2.1](#21-construction-stages). This repository redistributes no third-party
dataset content; the original terms of each source dataset apply.

## Configuration

Every script resolves its paths through `config.py` — there are no hard-coded
locations anywhere in the codebase. Point it at your data with one variable:

```bash
export FLOWTRACE_DATA_ROOT=/path/to/datasets      # default: ./data
export FLOWTRACE_OUTPUT_ROOT=/path/to/outputs     # default: ./outputs
```

Individual locations can be overridden without moving anything:

```bash
export FLOWTRACE_CICIDS2017_ROOT=/path/to/cicids2017
export FLOWTRACE_CICIDS2017_DB=/fast-disk/cicids_session.db
export FLOWTRACE_UNSW_NB15_TCP_PKL=/path/to/my_tcp_flows.pkl
```

The pattern is `FLOWTRACE_<DATASET>_<WHAT>`, where `<DATASET>` is `CICIDS2017`,
`UNSW_NB15`, or `CICDDOS2019` and `<WHAT>` is one of `ROOT`, `PCAPS`, `CSV`,
`PUBLIC_FLOW_CSV`, `PUBLIC_PACKET_CSV`, `DB`, `UNIQUE_KEYS`, `FLOW_IDS_CSV`,
`PACKETS`, `SESSION_PKLS`, `TCP_PKL`, or `UDP_PKL`.

The neural baselines pick their device from `FLOWTRACE_DEVICE` (default: `cuda`
when available, else `cpu`); which GPU that resolves to is left to
`CUDA_VISIBLE_DEVICES`, so nothing in the code pins a device index.

## Quick start

Every script's defaults already point at the configured locations, so the
commands below take no paths.

**First, a two-minute check that your setup works** — this caps extraction at a
few hundred flows per file instead of processing the whole benchmark:

```bash
python eval/extract_flow_features.py --max_flows 200
```

If that writes `outputs/features/proposed_flow/all_features.csv`, everything is
wired up correctly.

**Then the real run.** Derive the flow-level view and evaluate it:

```bash
python eval/extract_flow_features.py

python eval/evaluate_models_cicflowmeters.py \
  --input outputs/features/proposed_flow/all_features.csv \
  --benchmark_mode cicflowmeter_paper_like \
  --group_col flow_uid \
  --split_manifest_out outputs/splits/proposed_shared_split.csv \
  --results_csv outputs/results/e2_proposed_flow_paper_like.csv
```

That reproduces the "Flow — Proposed" rows of Table I. The payload-byte view is
the same shape of command with `extract_payload_bytes.py` and
`evaluate_models_payloadbytes.py`; see [2.3](#23-e0-derive-the-two-feature-views)
and [2.5](#25-e2-payload-byte-comparison-table-i-payload-rows-table-ii).

### What to expect

Feature extraction reads roughly 21 million packets across 1.7 million flows, so
plan for hours, not minutes. Use `--max_flows` (flow view) or `--max_packets`
(payload view) to try a pipeline before committing to a full run.

| Step | Rough cost |
| --- | --- |
| `extract_flow_features.py` (full) | Hours; streams batch by batch, modest RAM |
| `extract_payload_bytes.py` (full) | Hours; writes a large CSV — allow tens of GB of disk |
| `evaluate_models_cicflowmeters.py` | Minutes to an hour, CPU-bound |
| `evaluate_models_payloadbytes.py` | Longest step; a GPU helps the DNN and CNN-LSTM baselines |

Nothing loads the whole benchmark into memory: the extractors stream one pickle
batch at a time, and the evaluators read their CSVs in chunks (`--chunk_rows`).

## Using FlowTrace-IDB for your own task

The benchmark is not only an input to the scripts in this repository. Each PKL
file is a stream of reconstructed flows, and every flow is a plain pandas
DataFrame with one row per packet — so you can build your own features, models,
or analyses directly on the packet evidence.

### Load flows

Each file holds **many concatenated pickle objects**, so `pickle.load()` returns
only the first batch. Use the helpers in `utils/pickle_tools.py`, which stream
the file instead of reading it whole (the large TCP files expand to far more than
their on-disk size in memory):

```python
import config
from utils.pickle_tools import iter_flows, load_flows

path = config.CICIDS2017.tcp_pkl

# Peek at a few flows
for flow in iter_flows(path, limit=5):
    print(flow.shape, flow["label"].iloc[0], flow["transport"].iloc[0])

# Or grab a bounded sample as a list
flows = load_flows(path, limit=1000)
```

One flow looks like this — 1 row = 1 packet, in temporal order:

```python
flow[["Timestamp_float", "Source IP", "Destination IP",
      "Payload Length", "Direction"]].head(3)
#    Timestamp_float      Source IP Destination IP  Payload Length Direction
#       1.499255e+09  192.168.10.12   192.168.10.3              45   forward
#       1.499255e+09  192.168.10.12   192.168.10.3              45   forward
#       1.499255e+09   192.168.10.3  192.168.10.12              81   reverse
```

Full column lists are in [1.4](#14-labeled-packet-backed-pkl-files). `label` is
lowercased and constant within a flow; `transport` is `TCP` or `UDP`.

### Build your own per-flow features

Anything you can compute from a packet sequence, you can compute here. Attach
the same stable identifiers the released feature CSVs use so your results stay
comparable and splittable:

```python
import pandas as pd
from eval.metadata_utils import build_flow_metadata
from utils.pickle_tools import iter_flows

rows = []
for flow in iter_flows(path):
    meta = build_flow_metadata(path, flow)        # dataset, session_key, flow_uid, ...
    rows.append({
        **meta,
        "label": flow["label"].iloc[0],
        "n_packets": len(flow),
        "mean_payload": flow["Payload Length"].mean(),
        "burstiness": flow["Timestamp_float"].diff().std(),
        # ... your features here
    })

features = pd.DataFrame(rows)
```

`flow_uid` is what makes leakage-aware evaluation possible: group your train/test
split by it so packets from one reconstructed traffic instance cannot land on
both sides. To compare against the paper's numbers on identical samples, reuse
the published split manifest instead of resplitting:

```python
split = pd.read_csv("outputs/splits/proposed_shared_split.csv")
train = features[features.flow_uid.isin(split[split.split == "train"].flow_uid)]
test  = features[features.flow_uid.isin(split[split.split == "test"].flow_uid)]
```

### Work with a subset

`dataset`, `label`, and `transport` are the usual filters — for example, keeping
only web attacks from CICIDS2017:

```python
web = [f for f in iter_flows(config.CICIDS2017.tcp_pkl)
       if f["label"].iloc[0].startswith("web attack")]
```

Per-label and per-dataset counts are in `results/stats/`, so you can size a
subset before scanning for it.

### Reach the raw packet evidence

If you downloaded the SQLite databases too, you can go back to the packets
behind any session key — including sessions that label-consistency filtering
discarded, which is the point of keeping the packet-evidence layer:

```python
import sqlite3, zlib, pickle
import config

conn = sqlite3.connect(f"file:{config.CICIDS2017.db_path}?mode=ro", uri=True)
row = conn.execute(
    "SELECT packet_data FROM sessions WHERE session_key = ?",
    ("TCP-172.16.0.1:52026-192.168.10.50:6129",),
).fetchone()
packets = pickle.loads(zlib.decompress(row[0]))   # list of scapy packets
```

The `flow_ids` table in the same database holds the original public flow labels,
so you can join public annotations against packet sessions yourself. Schemas for
both tables are in [1.1](#11-sqlite-sessions-table) and
[1.2](#12-sqlite-flow_ids-table).

### Reuse the pipeline pieces

| Want | Use |
| --- | --- |
| CICFlowMeter-style features from a flow | `utils.flowmeter.calculate_flow_features(flow_df)` |
| Fixed-width payload-byte vectors | `eval/extract_payload_bytes.py`, or its `payload_vector_from_bytes()` |
| Stable identifiers for a flow | `eval.metadata_utils.build_flow_metadata(path, flow_df)` |
| Corrected TCP flow splitting on your own captures | `utils.packet_tools.split_tcp_sessions_df(df)` |
| Grouped, leakage-aware splits | `eval/split_utils.py` |

## Results

Result tables and figures from the paper are checked in under `results/`:

| Directory | Contents |
| --- | --- |
| `results/stats/` | Benchmark statistics per dataset, transport, and attack label, plus Markdown and LaTeX exports |
| `results/downstream/` | Model results for both feature views (Tables I and II) |
| `results/flow_construction_audit/` | Fragmentation and label-consistency audit, overall and by transport (Table III) |
| `results/figures/` | Attack-distribution figures (Fig. 1) as PDF, with the plotted data alongside |
| `results/figures_tex/` | pgfplots sources for the same figures |

Where each paper table comes from:

| Paper | Source |
| --- | --- |
| Table I — Flow, Public CSV | `results/downstream/e1_public_flow_label_matched_{cicids2017,unsw,cicddos2019}.csv` |
| Table I — Flow, Proposed | `results/downstream/e2_proposed_flow_paper_like.csv` (the `FT-2026` column is its `ALL DATASETS` row) |
| Table I — Payload-byte, Proposed | `results/downstream/e4_proposed_payloadbyte_all_and_each.csv` |
| Table II — Public PayloadByte | `results/downstream/e4_public_payloadbyte_cicids2017.csv` |
| Table II — Proposed | The `CICIDS2017` rows of `results/downstream/e4_proposed_payloadbyte_all_and_each.csv` |
| Table III | `results/flow_construction_audit/combined_by_transport_summary.csv` |
| Fig. 1 | `results/figures/pkl_*_attack_distribution.pdf`, data in `results/figures/pkl_attack_distribution_plotted.csv` |

Every model file has one row per (dataset, model) with accuracy, macro/weighted
precision, recall, and F1, plus a `status` column that records runs which failed
rather than dropping them. Path columns inside these CSVs (`path`,
`official_csv`) describe which artifact a row came from, in terms of this
repository's layout.

Headline findings, all macro F1 on grouped 80/20 splits:

- **Flow view.** FlowTrace-IDB is comparable to or better than the public flow
  CSV baseline on CICIDS2017 and UNSW-NB15 for every model reported — KNN rises
  from 0.6961 to 0.9498 and MLP from 0.7009 to 0.9344 on CICIDS2017, and all
  four models improve on UNSW-NB15. CICDDoS2019 behaves differently: KNN
  improves while the other three drop, plausibly because its heavy UDP-based
  DDoS traffic is reconstructed through labeled time-window selection.
- **Payload-byte view.** Random Forest reaches 0.8941 macro F1 on the integrated
  benchmark (0.9472 / 0.7660 / 0.9522 per dataset). Against the public
  PayloadByte reference on CICIDS2017, the FlowTrace-IDB view improves six of
  seven models; AdaBoost is the exception.
- **Construction audit.** 68.33% of public CICIDS2017 TCP session keys appear in
  more than one flow row, and 29,336 TCP keys carry more than one label.
  UNSW-NB15 fragmentation is far lower (1.22% TCP), while sampled CICDDoS2019
  shows 25,437 mixed-label UDP keys. Repeated keys are not automatically errors,
  but they mark exactly the cases where aggregate CSV rows hide how a flow was
  partitioned or labeled.

**The t-SNE visualization (Fig. 2) is not part of this pipeline.** It was
produced separately from the flow-feature CSV and the original CICIDS2017 CSV,
using a 10,000-instance class-preserving sample.

---

# Part 1 — Data reference

FlowTrace-IDB stores retained data in two layers:

| Layer | Artifact | Contents |
| --- | --- | --- |
| Packet-evidence layer | SQLite session databases | Parsed packets grouped by direction-invariant session key, plus the imported public flow-label table |
| Benchmark-object layer | Labeled packet-backed PKL files | Retained flow objects after corrected TCP splitting and label-consistency filtering |

Feature CSVs (flow-level and payload-byte) are derived from the second layer and
are not part of the release — regenerate them with the extraction scripts in
[2.3](#23-e0-derive-the-two-feature-views).

The PKL files alone are enough to reproduce every experiment in the paper. The
SQLite databases are only needed to re-run the construction stages, to inspect
packet evidence for sessions that filtering discarded, or to rebuild the
benchmark under different splitting or filtering rules.

## 1.1 SQLite: `sessions` table

Built by `db_creation/sqlite3_sessions_db_creation.py` (UNSW-NB15, CICDDoS2019)
and by `data_process/CICIDS2017/01_create_sessions_sqlite3_db.py` (CICIDS2017).

```sql
CREATE TABLE sessions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_key TEXT UNIQUE,
    proto       TEXT,
    src_ip      TEXT,
    src_port    INTEGER,
    dst_ip      TEXT,
    dst_port    INTEGER,
    packet_data BLOB
);
```

| Column | Meaning |
| --- | --- |
| `session_key` | Direction-normalized session identifier, e.g. `TCP-172.16.0.1:52026-192.168.10.50:6129`. Built as `min((src,sport,dst,dport), (dst,dport,src,sport))`, so both directions of a conversation share one row. ICMP uses `ICMP-<src>-<dst>`, ARP uses `ARP-<psrc>-<pdst>`. |
| `proto` | `TCP`, `UDP`, `ICMP`, or `ARP`. |
| `src_ip`, `src_port`, `dst_ip`, `dst_port` | Endpoints of the normalized key. Ports are `NULL` for ICMP and ARP. |
| `packet_data` | `zlib.compress(pickle.dumps([...]))` of a Python list of scapy packet objects, in capture order, with `pkt.time` preserved. |

Reading a session back:

```python
import sqlite3, zlib, pickle
import config

conn = sqlite3.connect(f"file:{config.CICIDS2017.db_path}?mode=ro", uri=True)
row = conn.execute(
    "SELECT packet_data FROM sessions WHERE session_key = ?", (key,)
).fetchone()
packets = pickle.loads(zlib.decompress(row[0]))   # list of scapy Ether (or IP) packets
```

Notes:

- The session store is built **before** labels are assigned. Packet grouping
  depends only on the canonical session key, so the same store works with any of
  the three source datasets without modification.
- Re-running a builder over an additional PCAP appends packets to an existing
  `session_key` row rather than replacing it, so one row can span multiple
  capture files.
- The CICIDS2017 table was populated from pre-split session pickles instead of
  raw PCAPs. Its DDL therefore omits `AUTOINCREMENT`, and the released database
  contains TCP sessions only.
- UNSW-NB15 packets were captured without an Ethernet layer, so their packet
  objects start at the IP layer. Anything reading `Source MAC` /
  `Destination MAC` must tolerate absence.

## 1.2 SQLite: `flow_ids` table

Inserted into the same database file by the Stage 2 scripts. It carries the
public flow annotations and is the join target for `sessions`. **The schema
differs per dataset**, because each public label source exposes different timing
fields.

CICIDS2017 (`cicids_session.db`):

```sql
CREATE TABLE "flow_ids" (
  "stime_flow" INTEGER, "duration" REAL,
  "Total Fwd Packets" REAL, "Total Backward Packets" REAL,
  "srcip" TEXT, "sport" REAL, "dstip" TEXT, "dsport" REAL,
  "protocol_m" REAL, "label" TEXT, "offset" REAL
);
```

CICDDoS2019 (`cicddos_session.db`) adds timezone-corrected start times:

```sql
CREATE TABLE "flow_ids" (
  "stime_flow" TEXT, "duration" INTEGER,
  "Total Fwd Packets" INTEGER, "Total Backward Packets" INTEGER,
  "srcip" TEXT, "sport" INTEGER, "dstip" TEXT, "dsport" INTEGER,
  "protocol_m" INTEGER, "label" TEXT, "offset" REAL,
  "stime_utc_n_3" TEXT, "stime_utc_p_4" TEXT, "stime_utc_p_4_ts" INTEGER
);
```

UNSW-NB15 (`unsw_session.db`) uses explicit start/end times instead of an offset:

```sql
CREATE TABLE "flow_ids" (
  "srcip" TEXT, "sport" INTEGER, "dstip" TEXT, "dsport" INTEGER,
  "protocol_m" TEXT, "stime" INTEGER, "ltime" INTEGER,
  "dur" REAL, "label" TEXT, "ltime_max" REAL
);
```

Cross-dataset differences that matter when writing queries:

- `protocol_m` is **numeric** in the CIC databases (`6` = TCP, `17` = UDP) but a
  **string** (`"TCP"`, `"UDP"`) in UNSW-NB15. `unified_data_preprocess.py`
  handles this with per-dataset `normalize_key()` and `get_sql_query()`; the CIC
  queries wrap it in `CAST(protocol_m AS INTEGER)` while the UNSW query compares
  it directly.
- `offset` (CIC only) records the timestamp granularity of the public label,
  `1.0` for second-resolution and `60.0` for minute-resolution. The TCP matcher
  floors/ceils the PCAP interval according to this value before testing
  containment.
- CICDDoS2019 matching uses `stime_utc_p_4_ts`, not `stime_flow`, because the
  published timestamps needed a timezone correction. `stime_flow` is a datetime
  string such as `2018-11-03 09:18:16.964447`, not an epoch value.
  `stime_utc_n_3` and `stime_utc_p_4` are the same instant shifted by -3 and +4
  hours, written as ISO strings with a `+00:00` suffix; `stime_utc_p_4_ts` is
  the epoch-second integer form of `stime_utc_p_4`.
- UNSW-NB15 matching uses `ltime_max`, precomputed as `max(ltime, stime + dur)`.
- UNSW-NB15 populates `label` from `attack_cat`, not from the binary `label`
  column of the public CSV.
- `label` keeps the public source's original casing here and is lowercased only
  when written into the PKL files. CICIDS2017 uses `BENIGN`, `DoS Hulk`,
  `PortScan`, `Web Attack – XSS` (with an en dash), and similar; UNSW-NB15 uses
  lowercase categories such as `normal`, `exploits`, `fuzzers`,
  `reconnaissance`; CICDDoS2019 uses `BENIGN`, `TFTP`, `Syn`, `MSSQL`,
  `DrDoS_SNMP`, `DrDoS_DNS`, and similar.
- CICDDoS2019 contains both `UDP-lag` and `UDPLag` as separate labels for the
  same attack. Lowercasing does not merge them, so any label-matching or
  class-mapping step has to fold them explicitly.

Both tables are indexed in each direction, so a bidirectional lookup uses an
index either way:

```sql
CREATE INDEX idx_forward_flow  ON flow_ids (srcip, dstip, sport, dsport, protocol_m);
CREATE INDEX idx_backward_flow ON flow_ids (dstip, srcip, dsport, sport, protocol_m);
```

## 1.3 `unique_keys.pkl`

A single pickled Python `set` of 5-tuples, written alongside `flow_ids` in
Stage 2 and used as the Stage 3 work list.

```python
{('192.168.10.5', 54796.0, '96.16.193.174', 443.0, 6.0), ...}   # (srcip, sport, dstip, dsport, protocol)
```

The protocol element follows the same per-dataset convention as
`flow_ids.protocol_m`: numeric for the CIC datasets, `"TCP"` / `"UDP"` for
UNSW-NB15.

## 1.4 Labeled packet-backed PKL files

Stage 3 appends to these files incrementally, so each file holds **multiple
pickled objects** concatenated, not one object. A plain `pickle.load()` returns
only the first batch.

```text
file  -> [batch, batch, ...]     # read every object until EOFError
batch -> list of DataFrames      # one dump per flush interval
df    -> one reconstructed flow; 1 row = 1 packet, sorted by Timestamp_float
```

Use the helpers in `utils/pickle_tools.py`:

```python
from utils.pickle_tools import load_all_pickles, flatten_batches
flows = flatten_batches(load_all_pickles(path))   # flat list of per-flow DataFrames
```

### Per-packet columns

Produced by `parse_packets()` in `utils/packet_tools.py`, plus `label` and
`transport` appended by the preprocessor.

Common columns (all transports):

```text
Timestamp, Timestamp_float, Packet Length, Source MAC, Destination MAC,
Source IP, Destination IP, TTL, IP ID, Fragment Offset, More Fragments,
Direction, IP Proto, Protocol, Source Port, Destination Port, Payload Length
```

TCP files add, for 41 columns total:

```text
TCP Flags, FIN Flag, SYN Flag, RST Flag, ACK Flag, PSH Flag, URG Flag,
CWE Flag, ECE Flag, Window Size, Header Length, Segment Size, Seq Num,
Ack Num, TCP Flag Bits, Session ID, Is SYN, Is SYN-ACK, Is ACK,
Payload Raw, Is HTTP Req, Is HTTP Resp, label, transport
```

UDP files add, for 24 columns total:

```text
Payload Raw, Is DNS, Is NTP, Is DHCP, DNS ID (first 2 bytes), label, transport
```

### Field notes

- `Payload Raw` is the first `PAYLOAD_LENGTH = 1500` bytes of the transport
  payload, decoded with `.decode('utf-8', errors='ignore')`. This is a lossy
  text view, not raw bytes; the `payload1500` suffix in the filenames refers to
  this cap. It is unrelated to the downstream `payload_byte_1` through
  `payload_byte_1500` numeric features produced by `eval/extract_payload_bytes.py`.
- `Direction` is `forward`, `reverse`, or `unknown`, relative to the normalized
  session endpoints, not to the packet's own source.
- `Timestamp_float` is the epoch seconds used for all label matching;
  `Timestamp` is its formatted local-time rendering.
- `label` is lowercased here (`benign`, `dos hulk`, `syn`, `tftp`,
  `reconnaissance`, ...). `transport` is `TCP` or `UDP`.
- **UNSW-NB15 PKLs have 39 TCP / 22 UDP columns**, because those captures have
  no Ethernet layer and therefore no `Source MAC` / `Destination MAC`. Code that
  consumes all three datasets must select columns defensively.
- One `session_key` can yield several DataFrames for TCP, because
  `split_tcp_sessions_df()` separates repeated connections that reuse the same
  5-tuple (Algorithm 1 in the paper, with tau = 60 s and gamma = 5 s). UDP is
  instead filtered to the time window of each labeled flow, because UDP has no
  connection-control flags.
- Flows with ambiguous or conflicting candidate labels are dropped during
  Stage 3 rather than being assigned a guess.

## 1.5 Identifiers added downstream

`session_key`, `flow_uid`, `dataset`, `source_file`, `capture_date`,
`transport`, `flow_start_ts`, `flow_end_ts`, and `packet_count` are **not**
columns of the PKL DataFrames. They are computed per flow by
`build_flow_metadata()` in `eval/metadata_utils.py` during feature extraction,
and only then appear in the feature CSVs.

`flow_uid` is `"flow-" + sha1(source_file | session_key | flow_start_ts | flow_end_ts | packet_count)`.
It is stable across re-extraction of the same inputs, which is what makes it
usable as the grouped train/test split key (`--group_col flow_uid`) shared by
the flow view and the payload-byte view. Multiple reconstructed segments that
reuse the same endpoint tuple still receive distinct identifiers, because the
flow time window and packet count enter the hash.

---

# Part 2 — Reproducing the experiments

Every command below is run from the repository root and resolves its paths
through `config.py`. Check what those paths resolve to before starting:

```bash
python config.py
```

The pipeline has two halves. **Construction** (Stages 1-3) turns raw PCAPs and
public labels into the packet-backed benchmark; you can skip it entirely by
downloading the released SQLite databases and PKL files. **Evaluation** (E0-E3)
derives feature views from the benchmark and reproduces the paper's tables and
figures.

```text
raw PCAPs + public labels
   └─ Stage 1 ─► SQLite `sessions`            packet-evidence layer
   └─ Stage 2 ─► SQLite `flow_ids` + unique_keys.pkl
   └─ Stage 3 ─► labeled packet-backed PKL    benchmark-object layer
        └─ E0 ─► flow-feature CSV + payload-byte CSV
             └─ E1/E2 ─► downstream model tables
             └─ E3    ─► flow-construction audit
```

## 2.1 Construction stages

### Stage 1: Build the packet-session databases

Packets are parsed from the raw captures, grouped by direction-invariant session
key, compressed, and written to the `sessions` table.

```bash
python db_creation/sqlite3_sessions_db_creation.py --dataset UNSW-NB15
python db_creation/sqlite3_sessions_db_creation.py --dataset CICDDoS2019
```

Both read every capture file under the dataset's configured `pcaps/` directory,
recursively. Override either side per run:

```bash
python db_creation/sqlite3_sessions_db_creation.py \
  --dataset CICDDoS2019 \
  --pcap-dir /path/to/captures \
  --db-path  /path/to/cicddos_session.db
```

CICIDS2017 has a dataset-specific builder that imports session pickles which
were split out of the PCAPs ahead of time, from `<session_pkl_dir>/TCP` and
`<session_pkl_dir>/UDP`:

```bash
python data_process/CICIDS2017/01_create_sessions_sqlite3_db.py
```

The generic builder also handles CICIDS2017 if you are rebuilding directly from
raw PCAPs instead:

```bash
python db_creation/sqlite3_sessions_db_creation.py --dataset CICIDS2017
```

Resource notes:

- The generic PCAP reader groups one capture file into an in-memory session
  cache before flushing to SQLite. For very large captures, run it on a machine
  with enough RAM, or use the pre-split session workflow.
- The resulting databases are large — CICDDoS2019 is by far the biggest at
  roughly 62 GB. See [Getting the data](#getting-the-data) for the size table.

### Stage 2: Insert public flow labels and unique keys

Each dataset inserts a normalized public flow-label table named `flow_ids` into
the same database file and writes `unique_keys.pkl`. The `flow_ids` table is the
bridge between public annotations and packet sessions.

```bash
# CICDDoS2019 first combines its per-day label CSVs into one file
python data_process/CICDDOS2019/01_combine_label_csv.py

python data_process/CICIDS2017/02_flow_ids_generation.py
python data_process/UNSW15/01_create_flow_ids_sqlite3_db.py
python data_process/CICDDOS2019/02_flow_ids_generation.py
```

Outputs, per dataset: the `flow_ids` table inside the session database, plus
`<csv_dir>/flow_ids.csv` and `<csv_dir>/unique_keys.pkl`.

### Stage 3: Build the labeled packet-backed PKL files

The refined preprocessing scripts read `unique_keys.pkl`, query the `sessions`
table, recover packet lists, apply corrected TCP flow splitting or UDP
time-window selection, assign labels from `flow_ids`, drop ambiguous cases, and
append labeled DataFrame batches to the PKL files.

```bash
python data_process/CICIDS2017/03_data_preprocess_refined.py
python data_process/UNSW15/02_data_preprocess_refined.py
python data_process/CICDDOS2019/04_data_preprocess_refined.py
```

`data_process/unified_data_preprocess.py` implements the same three pipelines
behind one entry point, which is convenient when changing matching rules in one
place:

```bash
python data_process/unified_data_preprocess.py --dataset CICIDS2017
```

Outputs land in each dataset's `packets_labeled/` directory as
`tcp_flows_payload1500.pkl` and `udp_flows_payload1500.pkl`. Each appended
pickle object is a batch; each batch is a list of DataFrames; each DataFrame is
one reconstructed flow, one row per packet. See
[1.4](#14-labeled-packet-backed-pkl-files) for the full schema.

Unique direction-invariant keys are shuffled and processed with per-label
key-processing targets of 20,000 for CICIDS2017 and UNSW-NB15 and 100,000 for
CICDDoS2019. These are targets on key processing, not final class-size caps: a
single key can yield multiple reconstructed TCP segments or UDP packet windows.

## 2.2 Benchmark statistics and figures

`eval/collect_proposed_dataset_stats.py` collects paper-ready statistics from
both construction layers.

Fast smoke test over one PKL batch per file:

```bash
python eval/collect_proposed_dataset_stats.py \
  --output_dir outputs/stats_smoke \
  --skip_sqlite \
  --max_pkl_batches 1 \
  --sample_size 1000 \
  --log_file outputs/logs/collect_stats_smoke.log
```

Full statistics:

```bash
python eval/collect_proposed_dataset_stats.py \
  --log_file outputs/logs/collect_stats_full.log
```

Memory-friendly SQLite summary that skips the expensive session-key `DISTINCT`
scans:

```bash
python eval/collect_proposed_dataset_stats.py \
  --output_dir outputs/stats_sqlite_basic \
  --skip_pkl --skip_sqlite_key_stats \
  --log_file outputs/logs/collect_stats_sqlite_basic.log
```

Main outputs (default `outputs/stats/`; a copy of the released run is in
`results/stats/`):

| File | Contents |
| --- | --- |
| `sqlite_db_summary.csv` | Database size, table availability, session rows, flow-label rows, label count |
| `sqlite_session_proto_counts.csv` | Stored packet sessions by transport protocol |
| `sqlite_flow_label_counts.csv` | Per-attack label distribution imported from the public annotations |
| `sqlite_flow_proto_label_counts.csv` | The same distribution split by transport |
| `pkl_file_summary.csv` | Per-PKL batch/flow/packet counts, payload coverage, packets per flow, time range |
| `pkl_dataset_label_counts.csv` | Retained flow counts per attack label and source dataset |
| `pkl_dataset_label_summary.csv` | Per-attack flows, packets, payload bytes, packets per flow, durations |
| `pkl_dataset_transport_label_summary.csv` | The same per-attack statistics split by TCP and UDP |
| `pkl_dataset_transport_summary.csv` | Retained flow and packet counts by dataset and transport |
| `proposed_dataset_stats.md`, `proposed_dataset_stats_tables.tex` | Convenience exports for drafting |

Notes: SQLite packet decoding (`--decode_sqlite_packets`) is optional because it
decompresses packet blobs and is slow. The PKL collector streams batches and
never loads the whole benchmark into memory. Percentiles are approximate and use
reservoir sampling controlled by `--sample_size`.

Attack-distribution figures (Fig. 1):

```bash
python eval/plot_attack_distributions.py          # PDF/SVG/PNG via matplotlib
python eval/build_distribution_figures_tex.py     # pgfplots source for Overleaf
```

Released copies: `results/figures/` and `results/figures_tex/`.

## 2.3 E0: Derive the two feature views

Both views come from the same retained packet-backed objects, which is what lets
the flow and payload-byte comparisons run on matched samples.

```bash
python eval/extract_flow_features.py \
  --output_dir outputs/features/proposed_flow

python eval/extract_payload_bytes.py \
  --output_dir outputs/features/proposed_payload \
  --length 1500 \
  --log_file outputs/logs/extract_payload.log
```

Outputs:

```text
outputs/features/proposed_flow/all_features.csv
outputs/features/proposed_payload/all_payloadbyte_features_1500.csv
```

- `extract_flow_features.py` converts each packet-backed flow into
  CICFlowMeter-style aggregate features.
- `extract_payload_bytes.py` converts packets into fixed-width `payload_byte_1`
  through `payload_byte_1500` features augmented with packet length, transport
  protocol, TTL, and inter-packet timing.
- Both retain `dataset`, `session_key`, and `flow_uid`, which are needed for
  per-dataset reporting and grouped train/test splitting.
- The payload extractor drops packets with empty or unrecoverable payloads. This
  is expected and is part of the payload-byte preprocessing.

Skip this section if the two CSVs above already exist.

## 2.4 E1: Flow-based comparison (Table I, flow rows)

Public flow datasets are evaluated **per dataset**, not as one merged public
file, because CICIDS2017, UNSW-NB15, and CICDDoS2019 do not share a raw feature
schema; forcing them into one CSV creates a union-schema artifact. FlowTrace-IDB
is evaluated both as `ALL DATASETS` and per dataset, because its extraction
produces one unified schema across all three.

Public labels are filtered to the FlowTrace-IDB label set before evaluation, so
each model-to-model comparison covers the same class space. UNSW-NB15 is
evaluated as a multiclass problem using `attack_cat`, not the binary `label`
column.

### E1.1: Cap the public CICDDoS2019 flow CSV

The full public CICDDoS2019 flow release is too large to load for the classical
baseline, so it is streamed and capped per label:

```bash
python eval/build_cicddos2019_sampled_baseline.py
```

This is a label-aware cap, not a global random sample. Labels at or below
150,000 rows are kept in full; larger labels are downsampled to 150,000 with
`random_state=42`. That preserves minority attack coverage while reducing the
dominant DDoS classes. Skip this if
`outputs/baselines/cicddos2019_baseline_sampled.csv` already exists.

### E1.2: Build label-matched public flow CSVs

```bash
python eval/build_label_matched_flow_baseline.py \
  --source CICIDS2017=data/CICIDS2017/CICIDS2017_preprocessed.csv \
  --output outputs/baselines/public_flow_label_matched_cicids2017.csv \
  --summary_csv outputs/baselines/public_flow_label_matched_cicids2017_summary.csv \
  --chunk_rows 200000

python eval/build_label_matched_flow_baseline.py \
  --source UNSW-NB15=data/UNSW-NB15/UNSW-NB15_preprocessed.csv \
  --output outputs/baselines/public_flow_label_matched_unsw.csv \
  --summary_csv outputs/baselines/public_flow_label_matched_unsw_summary.csv \
  --chunk_rows 200000

python eval/build_label_matched_flow_baseline.py \
  --source CICDDoS2019=outputs/baselines/cicddos2019_baseline_sampled.csv \
  --output outputs/baselines/public_flow_label_matched_cicddos2019.csv \
  --summary_csv outputs/baselines/public_flow_label_matched_cicddos2019_summary.csv \
  --chunk_rows 200000
```

Expected: CICIDS2017 loses labels absent from the retained CICIDS2017 subset,
such as `heartbleed`. UNSW-NB15 keeps all 10 labels. CICDDoS2019 loses labels
absent from the retained subset, such as `ddos_portmap_reflection` and
`ddos_udp_flood`.

### E1.3: Evaluate the label-matched public flow baselines

```bash
for ds in cicids2017 unsw cicddos2019; do
  python eval/evaluate_models_cicflowmeters.py \
    --input outputs/baselines/public_flow_label_matched_${ds}.csv \
    --benchmark_mode cicflowmeter_paper_like \
    --group_col baseline_row_id \
    --results_csv outputs/results/e1_public_flow_label_matched_${ds}.csv \
    --log_file outputs/logs/e1_public_flow_label_matched_${ds}.log
done
```

- `--benchmark_mode cicflowmeter_paper_like` uses the CICFlowMeter-style
  paper-like setting, including Random-Forest-based selection of the top 25
  features.
- `--group_col baseline_row_id` gives each public CSV row an independent group
  identifier. Public flow-only CSVs expose no packet-backed flow ID, so
  row-level grouping is the safest available baseline grouping.
- The evaluator reports accuracy, macro F1, weighted F1, and per-class
  classification reports in the logs.
- QDA can fail when a class has too few samples relative to the selected feature
  count. Failed runs are retained in the output rather than silently dropped.

### E1.4: Evaluate the FlowTrace-IDB flow view

```bash
python eval/evaluate_models_cicflowmeters.py \
  --input outputs/features/proposed_flow/all_features.csv \
  --benchmark_mode cicflowmeter_paper_like \
  --group_col flow_uid \
  --split_manifest_out outputs/splits/proposed_shared_split.csv \
  --results_csv outputs/results/e2_proposed_flow_paper_like.csv \
  --log_file outputs/logs/e2_proposed_flow_paper_like.log
```

This evaluates the benchmark as `ALL DATASETS` and each dataset subset
separately, and writes the shared split manifest plus per-dataset manifests
(`proposed_shared_split.cicids2017.csv` and so on). The split is an 80/20
grouped split with random seed 42, grouped by `flow_uid` so features from one
reconstructed traffic instance cannot appear in both train and test.

**Reuse this manifest in E2** so the flow and payload-byte views are compared on
exactly the same traffic samples.

## 2.5 E2: Payload-byte comparison (Table I payload rows, Table II)

The public Payload-Byte comparison covers CICIDS2017 and UNSW-NB15, matching the
scope of the original Payload-Byte work. CICDDoS2019 is not part of the strict
public payload baseline.

The downloaded public flow CSVs contain no payload bytes, so the public payload
baseline has to be regenerated from labeled packet-level CSV intermediates.
Those intermediates live in each dataset's configured `labeled_packet_csv/`
directory (`FLOWTRACE_<DATASET>_PUBLIC_PACKET_CSV`).

### E2.1: Regenerate balanced public payload-byte CSVs

```bash
python -B eval/build_payloadbyte_reference_csv.py \
  data/CICIDS2017/labeled_packet_csv/combined_labelled_cleaned_sorted_pcap_csv.csv \
  --output outputs/baselines/payloadbyte_public_cicids2017_balanced_regen.csv \
  --dataset CICIDS2017 \
  --chunk_rows 1000 \
  --max_rows_per_label 100000 \
  --input_reader csv \
  --progress_file outputs/logs/payloadbyte_cicids2017_regen.progress.json \
  --log_file outputs/logs/payloadbyte_cicids2017_regen.log

python -B eval/build_payloadbyte_reference_csv.py \
  data/UNSW-NB15/labeled_packet_csv \
  --recursive \
  --output outputs/baselines/payloadbyte_public_unsw_balanced_regen.csv \
  --dataset UNSW-NB15 \
  --chunk_rows 1000 \
  --max_rows_per_label 100000 \
  --input_reader csv \
  --progress_file outputs/logs/payloadbyte_unsw_regen.progress.json \
  --log_file outputs/logs/payloadbyte_unsw_regen.log
```

`--max_rows_per_label 100000` is a label-aware cap that keeps rare classes and
caps only large ones. Do **not** substitute a random `--max_rows_per_dataset`
cap for a final run: it can drop rare attacks such as SQL injection, worms, or
portscan entirely.

Expected coverage: CICIDS2017 regeneration includes all public CICIDS2017 labels
before matching, including rare ones such as `web attack - sql injection`,
`portscan`, and `bot`; UNSW-NB15 includes all 10 classes. These files are large
— check the progress JSON and logs before evaluating.

### E2.2: Filter the public payload CSVs to the FlowTrace-IDB label set

```bash
python eval/filter_payloadbyte_to_proposed_labels.py \
  --input outputs/baselines/payloadbyte_public_cicids2017_balanced_regen.csv \
  --output outputs/baselines/payloadbyte_public_cicids2017_label_matched.csv \
  --dataset CICIDS2017 \
  --chunk_rows 20000 \
  --summary_csv outputs/baselines/payloadbyte_public_cicids2017_label_matched_summary.csv

python eval/filter_payloadbyte_to_proposed_labels.py \
  --input outputs/baselines/payloadbyte_public_unsw_balanced_regen.csv \
  --output outputs/baselines/payloadbyte_public_unsw_label_matched.csv \
  --dataset UNSW-NB15 \
  --chunk_rows 20000 \
  --summary_csv outputs/baselines/payloadbyte_public_unsw_label_matched_summary.csv
```

The filter uses the flow-feature CSV as the label anchor (`--proposed`, which
defaults to `outputs/features/proposed_flow/all_features.csv`) because that file
carries the retained per-dataset label coverage. CICIDS2017 drops `heartbleed`;
UNSW-NB15 should lose no attack category.

### E2.3: Evaluate the label-matched public payload-byte baselines

```bash
CUDA_VISIBLE_DEVICES=0 python eval/evaluate_models_payloadbytes.py \
  --input outputs/baselines/payloadbyte_public_cicids2017_label_matched.csv \
  --mode strict \
  --benchmark_mode payloadbyte_paper \
  --datasets CICIDS2017 \
  --per_dataset_only \
  --group_col baseline_row_id \
  --chunk_rows 50000 \
  --results_csv outputs/results/e4_public_payloadbyte_cicids2017.csv \
  --log_file outputs/logs/e4_public_payloadbyte_cicids2017.log

CUDA_VISIBLE_DEVICES=0 python eval/evaluate_models_payloadbytes.py \
  --input outputs/baselines/payloadbyte_public_unsw_label_matched.csv \
  --mode strict \
  --benchmark_mode payloadbyte_paper \
  --datasets UNSW-NB15 \
  --per_dataset_only \
  --group_col baseline_row_id \
  --chunk_rows 50000 \
  --results_csv outputs/results/e4_public_payloadbyte_unsw.csv \
  --log_file outputs/logs/e4_public_payloadbyte_unsw.log
```

- `--mode strict` follows the original Payload-Byte scope (CICIDS2017 and
  UNSW-NB15).
- `--benchmark_mode payloadbyte_paper` runs the Payload-Byte model family:
  Logistic Regression, KNN, Random Forest, AdaBoost, MLP, DNN, and CNN-LSTM.
- `--chunk_rows 50000` lowers memory pressure during loading.
- `CUDA_VISIBLE_DEVICES` selects the GPU; set `FLOWTRACE_DEVICE=cpu` to force CPU.

### E2.4: Evaluate the FlowTrace-IDB payload-byte view

```bash
CUDA_VISIBLE_DEVICES=0 python eval/evaluate_models_payloadbytes.py \
  --input outputs/features/proposed_payload/all_payloadbyte_features_1500.csv \
  --mode extended \
  --benchmark_mode payloadbyte_paper \
  --group_col flow_uid \
  --split_manifest_in outputs/splits/proposed_shared_split.csv \
  --results_csv outputs/results/e4_proposed_payloadbyte_all_and_each.csv \
  --log_file outputs/logs/e4_proposed_payloadbyte_all_and_each.log
```

`--mode extended` is required because the integrated benchmark also contains
CICDDoS2019. `--split_manifest_in` reuses the E1.4 split so the flow and
payload-byte views describe the same traffic instances. For strict comparison
against the public Payload-Byte baseline, compare only the CICIDS2017 and
UNSW-NB15 rows.

## 2.6 E3: Flow-construction and label-consistency audit (Table III)

This is not a classifier experiment. It compares public flow CSV rows against
packet-backed FlowTrace-IDB flows using bidirectional session keys, and measures
repeated public rows per session key, mixed-label session keys, overlap with
retained keys, and per-transport summaries.

```bash
python eval/validate_flow_construction.py \
  --dataset cicids2017 \
  --official_csv data/CICIDS2017/CICIDS2017_preprocessed.csv \
  --chunksize 250000

python eval/validate_flow_construction.py \
  --dataset unsw \
  --official_csv data/UNSW-NB15/UNSW-NB15_preprocessed.csv \
  --chunksize 250000

python eval/validate_flow_construction.py \
  --dataset cicddos2019 \
  --official_csv outputs/baselines/cicddos2019_baseline_sampled.csv \
  --chunksize 250000

python eval/combine_audit_summaries.py
```

Outputs land in `outputs/results/flow_construction_audit/`: per-dataset
`*_summary.csv`, `*_by_transport_summary.csv`, `*_fragmentation_examples.csv`,
and `*_overlap_fragmentation_examples.csv`, plus the two combined tables.
Released copies are in `results/flow_construction_audit/`.

Metric guide:

| Column | Meaning |
| --- | --- |
| `official_rows_read` | Public flow rows processed |
| `official_unique_session_keys` | Bidirectional session keys in the public CSV |
| `official_fragmented_session_keys` | Public keys appearing in more than one row |
| `official_fragmented_session_pct` | Fraction of public keys that appear multiple times |
| `official_mixed_label_session_keys` | Public keys carrying more than one label |
| `proposed_flows` | Retained packet-backed flow objects |
| `proposed_unique_session_keys` | Bidirectional session keys in the benchmark |
| `proposed_multi_flow_session_keys` | Retained keys represented by more than one flow object |
| `overlapping_session_keys` | Keys present in both representations |
| `official_key_coverage_by_proposed` | Fraction of public keys that overlap with retained keys |
| `proposed_key_coverage_by_official` | Fraction of retained keys that overlap with public keys |

Interpretation:

- Cite the `TCP` rows of `combined_by_transport_summary.csv` for the TCP
  fragmentation claim.
- Repeated bidirectional keys are **not** automatically errors: endpoint tuples
  get reused by long-lived services, repeated client-server communication, or
  multiple connections between the same hosts. The point is that high
  fragmentation rates and mixed-label keys mark cases where aggregate flow rows
  may obscure packet partitioning or label assignment, and that a packet-backed
  representation makes those cases traceable.
- Proposed key coverage is the fraction of retained FlowTrace-IDB keys that also
  appear in the audited public CSV — not a retention rate over all public keys.
  For CICDDoS2019 it is computed against the sampled baseline CSV rather than
  the full public release, which is why its coverage is far below 100%.
- Do not describe this audit as an accuracy experiment.

## 2.7 Sanity checks and reading the tables

```bash
# Label-matching summaries
cat outputs/baselines/public_flow_label_matched_*_summary.csv
cat outputs/baselines/payloadbyte_public_*_label_matched_summary.csv

# Result files exist and are non-empty
ls -lh outputs/results/

# Logs completed cleanly
tail -n 40 outputs/logs/e2_proposed_flow_paper_like.log
```

- **Macro F1 is the metric to read.** These datasets are highly imbalanced, and
  rare attack classes are exactly what a benchmark should be judged on.
- Compare only matched rows: same feature view, same model, same dataset, with
  public labels filtered to the FlowTrace-IDB label set.
- `ALL DATASETS` rows are meaningful only for FlowTrace-IDB, whose feature
  representation is unified across the three sources.

---

## Citation

```bibtex
@inproceedings{gong2026flowtraceidb,
  title     = {{FlowTrace-IDB}: An Integrated Benchmark for Network Intrusion
               Detection with Flow, Packet, and Label Alignment},
  author    = {Gong, Qixu and Liu, Jiefei and Cao, Huiping and
               Misra, Satyajayant and Harikumar, Jayashree},
  booktitle = {IEEE Military Communications Conference (MILCOM)},
  year      = {2026}
}
```

## License

Code in this repository is released under the MIT License; see `LICENSE`. The
underlying CICIDS2017, UNSW-NB15, and CICDDoS2019 captures remain subject to the
terms of their original providers.

## Acknowledgment

This work was supported by the DEVCOM Analysis Center under Cooperative
Agreement Nos. W911QX23D0009 and W911NF2220001, and in part by NSF awards
2148358, 2417062, and 1914635.
