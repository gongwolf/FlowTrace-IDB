"""Central path configuration for the FlowTrace-IDB pipeline.

Every script in this repository resolves its inputs and outputs through this
module, so no absolute path is hard-coded anywhere else.

Layout
------
All large data lives under a single data root, which defaults to ``./data``
next to this file and can be moved anywhere with one environment variable::

    export FLOWTRACE_DATA_ROOT=/path/to/datasets

    $FLOWTRACE_DATA_ROOT/
      CICIDS2017/
        pcaps/                      raw PCAP traces (from the dataset provider)
        csv/                        public flow-label CSVs + unique_keys.pkl
        cicids_session.db           packet-session SQLite DB (Stage 1-2)
        packets_labeled/            labeled packet-backed PKL files (Stage 3)
      UNSW-NB15/
        pcaps/  csv/  unsw_session.db  packets_labeled/
      CICDDoS2019/
        pcaps/  csv/  cicddos_session.db  packets_labeled/

Individual locations can be overridden without moving anything, e.g.::

    export FLOWTRACE_CICIDS2017_ROOT=/path/to/cicids2017
    export FLOWTRACE_CICIDS2017_DB=/fast-disk/cicids_session.db
    export FLOWTRACE_CICIDS2017_TCP_PKL=/path/to/tcp_flows.pkl

The general form is ``FLOWTRACE_<DATASET>_<WHAT>``, where ``<DATASET>`` is
CICIDS2017, UNSW_NB15, or CICDDOS2019 and ``<WHAT>`` is one of ROOT, PCAPS, CSV,
PUBLIC_FLOW_CSV, PUBLIC_PACKET_CSV, DB, UNIQUE_KEYS, FLOW_IDS_CSV, PACKETS,
SESSION_PKLS, TCP_PKL, or UDP_PKL.

Run ``python config.py`` to print every resolved path and whether it exists.
The released SQLite databases and PKL files can simply be downloaded into this
layout instead of being rebuilt; see the README.
"""

from __future__ import annotations

import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent

#: Root of all datasets. Override with FLOWTRACE_DATA_ROOT.
DATA_ROOT = Path(os.environ.get("FLOWTRACE_DATA_ROOT", REPO_ROOT / "data")).expanduser()

#: Root for generated experiment artifacts. Override with FLOWTRACE_OUTPUT_ROOT.
OUTPUT_ROOT = Path(
    os.environ.get("FLOWTRACE_OUTPUT_ROOT", REPO_ROOT / "outputs")
).expanduser()

FEATURES_DIR = OUTPUT_ROOT / "features"
BASELINES_DIR = OUTPUT_ROOT / "baselines"
SPLITS_DIR = OUTPUT_ROOT / "splits"
RESULTS_DIR = OUTPUT_ROOT / "results"
LOGS_DIR = OUTPUT_ROOT / "logs"
STATS_DIR = OUTPUT_ROOT / "stats"
FIGURES_DIR = OUTPUT_ROOT / "figures"

#: Canonical artifacts produced by the evaluation pipeline. Every script that
#: consumes one of these uses the value below as its command-line default.
PROPOSED_FLOW_FEATURES = FEATURES_DIR / "proposed_flow" / "all_features.csv"
PROPOSED_PAYLOAD_FEATURES = (
    FEATURES_DIR / "proposed_payload" / "all_payloadbyte_features_1500.csv"
)
CICDDOS2019_SAMPLED_BASELINE = BASELINES_DIR / "cicddos2019_baseline_sampled.csv"
SHARED_SPLIT_MANIFEST = SPLITS_DIR / "proposed_shared_split.csv"
FLOW_AUDIT_DIR = RESULTS_DIR / "flow_construction_audit"

#: Number of payload bytes retained per packet in the released PKL files.
PAYLOAD_LENGTH = 1500

#: Corrected TCP flow splitting parameters used for the released benchmark
#: (Algorithm 1 in the paper): idle timeout tau and orphan gap gamma, in seconds.
TCP_IDLE_TIMEOUT = 60
TCP_ORPHAN_GAP = 5


def _env(dataset: str, suffix: str) -> str | None:
    """Read FLOWTRACE_<DATASET>_<SUFFIX>, e.g. FLOWTRACE_CICIDS2017_DB.

    Both spellings of a hyphenated dataset name are accepted, so UNSW-NB15 reads
    either FLOWTRACE_UNSW_NB15_DB or FLOWTRACE_UNSWNB15_DB.
    """
    upper = dataset.upper()
    for name in (upper.replace("-", "_"), upper.replace("-", "").replace("_", "")):
        value = os.environ.get("FLOWTRACE_{}_{}".format(name, suffix))
        if value:
            return value
    return None


class DatasetPaths:
    """Resolved on-disk locations for one source dataset."""

    def __init__(self, name, dirname, db_filename, public_flow_csv_name):
        self.name = name
        self.dirname = dirname
        self.root = Path(
            _env(dirname, "ROOT") or (DATA_ROOT / dirname)
        ).expanduser()
        self._db_filename = db_filename
        self._public_flow_csv_name = public_flow_csv_name

    # --- inputs -------------------------------------------------------
    @property
    def pcap_dir(self) -> Path:
        """Directory holding the raw PCAP traces from the dataset provider."""
        return Path(_env(self.dirname, "PCAPS") or (self.root / "pcaps"))

    @property
    def csv_dir(self) -> Path:
        """Directory holding public label CSVs and derived key files."""
        return Path(_env(self.dirname, "CSV") or (self.root / "csv"))

    @property
    def public_flow_csv(self) -> Path:
        """Public preprocessed flow CSV distributed with the source dataset."""
        return Path(
            _env(self.dirname, "PUBLIC_FLOW_CSV")
            or (self.root / self._public_flow_csv_name)
        )

    @property
    def public_packet_csv_dir(self) -> Path:
        """Labeled packet-level CSV intermediates (PayloadByte-style baselines)."""
        return Path(
            _env(self.dirname, "PUBLIC_PACKET_CSV")
            or (self.root / "labeled_packet_csv")
        )

    # --- construction artifacts --------------------------------------
    @property
    def db_path(self) -> Path:
        """Packet-session SQLite database (``sessions`` + ``flow_ids`` tables)."""
        return Path(_env(self.dirname, "DB") or (self.root / self._db_filename))

    @property
    def unique_keys_path(self) -> Path:
        """Pickled set of public flow keys used as the Stage 3 work list."""
        return Path(
            _env(self.dirname, "UNIQUE_KEYS") or (self.csv_dir / "unique_keys.pkl")
        )

    @property
    def flow_ids_csv(self) -> Path:
        """Normalized public flow labels, before ingestion into ``flow_ids``."""
        return Path(_env(self.dirname, "FLOW_IDS_CSV") or (self.csv_dir / "flow_ids.csv"))

    @property
    def session_pkl_dir(self) -> Path:
        """Optional pre-split per-session pickles (``TCP/`` and ``UDP/``).

        Only used by the CICIDS2017-specific builder, which imports sessions
        that were split out of the PCAPs ahead of time instead of re-reading
        the raw captures.
        """
        return Path(
            _env(self.dirname, "SESSION_PKLS") or (self.root / "pcap_sessions_all")
        )

    @property
    def packets_dir(self) -> Path:
        """Directory holding the labeled packet-backed PKL files."""
        return Path(
            _env(self.dirname, "PACKETS") or (self.root / "packets_labeled")
        )

    def pkl_path(self, transport: str) -> Path:
        """Resolve the labeled PKL file for ``transport`` ('tcp' or 'udp').

        An explicit ``FLOWTRACE_<DATASET>_TCP_PKL`` / ``_UDP_PKL`` override wins.
        Otherwise the canonical release name is used when present, and any
        single ``<transport>_*payload<N>.pkl`` in ``packets_dir`` is accepted so
        that locally produced filenames keep working.
        """
        transport = transport.lower()
        override = _env(self.dirname, "{}_PKL".format(transport.upper()))
        if override:
            return Path(override).expanduser()

        canonical = self.packets_dir / "{}_flows_payload{}.pkl".format(
            transport, PAYLOAD_LENGTH
        )
        if canonical.exists() or not self.packets_dir.is_dir():
            return canonical

        matches = sorted(self.packets_dir.glob("{}_*payload{}*.pkl".format(transport, PAYLOAD_LENGTH)))
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            raise RuntimeError(
                "Multiple {} PKL candidates in {}: {}. Set {} to pick one.".format(
                    transport.upper(),
                    self.packets_dir,
                    ", ".join(m.name for m in matches),
                    "FLOWTRACE_{}_{}_PKL".format(
                        self.dirname.upper().replace("-", "").replace("_", ""),
                        transport.upper(),
                    ),
                )
            )
        return canonical

    @property
    def tcp_pkl(self) -> Path:
        return self.pkl_path("tcp")

    @property
    def udp_pkl(self) -> Path:
        return self.pkl_path("udp")

    def __repr__(self):
        return "DatasetPaths({!r}, root={})".format(self.name, self.root)


CICIDS2017 = DatasetPaths(
    name="CICIDS2017",
    dirname="CICIDS2017",
    db_filename="cicids_session.db",
    public_flow_csv_name="CICIDS2017_preprocessed.csv",
)

UNSW_NB15 = DatasetPaths(
    name="UNSW-NB15",
    dirname="UNSW-NB15",
    db_filename="unsw_session.db",
    public_flow_csv_name="UNSW-NB15_preprocessed.csv",
)

CICDDOS2019 = DatasetPaths(
    name="CICDDoS2019",
    dirname="CICDDoS2019",
    db_filename="cicddos_session.db",
    public_flow_csv_name="combined_labels_cicddos2019.csv",
)

DATASETS = {
    "CICIDS2017": CICIDS2017,
    "UNSW-NB15": UNSW_NB15,
    "CICDDoS2019": CICDDOS2019,
}

#: Aliases accepted on the command line and in filenames.
_ALIASES = {
    "cicids": "CICIDS2017",
    "cicids2017": "CICIDS2017",
    "unsw": "UNSW-NB15",
    "unsw15": "UNSW-NB15",
    "unswnb15": "UNSW-NB15",
    "unsw_nb15": "UNSW-NB15",
    "cicddos": "CICDDoS2019",
    "cicddos2019": "CICDDoS2019",
}


def get_dataset(name: str) -> DatasetPaths:
    """Look up a dataset by canonical name or alias (case-insensitive)."""
    key = str(name).strip()
    if key in DATASETS:
        return DATASETS[key]
    normalized = key.lower().replace("-", "").replace(" ", "")
    canonical = _ALIASES.get(normalized) or _ALIASES.get(key.lower())
    if canonical:
        return DATASETS[canonical]
    raise KeyError(
        "Unknown dataset {!r}. Known: {}".format(name, ", ".join(DATASETS))
    )


def all_labeled_pkls():
    """Every labeled packet-backed PKL file, TCP then UDP, per dataset."""
    return [ds.pkl_path(t) for ds in DATASETS.values() for t in ("tcp", "udp")]


def ensure_output_dirs():
    """Create the standard output directories."""
    for path in (
        FEATURES_DIR,
        BASELINES_DIR,
        SPLITS_DIR,
        RESULTS_DIR,
        LOGS_DIR,
        STATS_DIR,
        FIGURES_DIR,
    ):
        path.mkdir(parents=True, exist_ok=True)


def describe() -> str:
    """Readiness report for `python config.py`.

    Says which files are in place, and therefore which parts of the pipeline can
    run right now. This is the fastest way to check that downloaded artifacts
    landed where the scripts expect them.
    """
    lines = [
        "FlowTrace-IDB path configuration",
        "=" * 70,
        "data root   : {}".format(DATA_ROOT),
        "output root : {}".format(OUTPUT_ROOT),
        "",
    ]

    pkl_ready, db_ready = [], []
    for ds in DATASETS.values():
        lines.append("[{}]".format(ds.name))
        lines.append("  root            : {}".format(ds.root))

        db_ok = ds.db_path.exists()
        db_ready.append(db_ok)
        lines.append("  session db      : [{}] {}".format("OK" if db_ok else "  ", ds.db_path))

        for transport in ("tcp", "udp"):
            try:
                path = ds.pkl_path(transport)
                ok = path.exists()
            except RuntimeError as exc:
                pkl_ready.append(False)
                lines.append("  {} flows       : [!!] {}".format(transport, exc))
                continue
            pkl_ready.append(ok)
            lines.append(
                "  {} flows       : [{}] {}".format(transport, "OK" if ok else "  ", path)
            )

        lines.append("  (rebuild only)  pcaps: {}".format(ds.pcap_dir))
        lines.append("                  csv  : {}".format(ds.csv_dir))
        lines.append("")

    lines.append("=" * 70)
    n_pkl, n_db = sum(pkl_ready), sum(db_ready)
    lines.append("labeled flow files : {}/6 present".format(n_pkl))
    lines.append("session databases  : {}/3 present".format(n_db))
    lines.append("")

    if n_pkl == 6:
        lines.append("Ready to run every experiment in the paper.")
        lines.append("  Next: python eval/extract_flow_features.py")
    elif n_pkl:
        lines.append("Partially ready. Experiments covering the present datasets can run;")
        lines.append("pass the files you have explicitly, e.g.")
        lines.append("  python eval/extract_flow_features.py <path/to/one.pkl>")
    else:
        lines.append("No labeled flow files found. Download them and place them under")
        lines.append("  {}/<DATASET>/packets_labeled/".format(DATA_ROOT))
        lines.append("or set FLOWTRACE_DATA_ROOT to wherever they already are.")

    if n_db < 3:
        lines.append("")
        lines.append(
            "Session databases are optional: they are needed only to rebuild the "
            "benchmark or to inspect packet evidence that filtering discarded."
        )
    return "\n".join(lines)


if __name__ == "__main__":
    print(describe())
