# Put the downloaded FlowTrace-IDB data here

This directory is an empty placeholder. The benchmark files are distributed
separately (see "Getting the data" in the top-level README) — download them and
drop them into the tree below, keeping the filenames they came with.

```text
data/
  CICIDS2017/
    cicids_session.db                              3.6 GB   (optional)
    packets_labeled/
      tcp_flows_payload1500.pkl                    3.8 GB
      udp_flows_payload1500.pkl                   16.0 MB
  UNSW-NB15/
    unsw_session.db                               16.3 GB   (optional)
    packets_labeled/
      tcp_flows_payload1500.pkl                    4.6 GB
      udp_flows_payload1500.pkl                   57.3 MB
  CICDDoS2019/
    cicddos_session.db                            62.0 GB   (optional)
    packets_labeled/
      tcp_flows_payload1500.pkl                    1.2 GB
      udp_flows_payload1500.pkl                    6.6 GB
```

The six `packets_labeled/*.pkl` files (~16 GB) are enough for every experiment
in the paper and for building your own features. The three `*.db` files (~82 GB)
are optional — they hold the raw packet evidence, and are needed only to rebuild
the benchmark or to inspect sessions that label-consistency filtering discarded.

## Check that they landed correctly

From the repository root:

```bash
python config.py
```

Every file is listed with `[OK]` or blank, followed by a readiness verdict. Any
path shown as missing is exactly where the code expects that file.

## You do not have to use this directory

If the files already live elsewhere — another disk, a shared mount — leave them
there and point one variable at their parent:

```bash
export FLOWTRACE_DATA_ROOT=/path/to/where/you/put/them
```

Per-dataset and per-file overrides are also available; see "Configuration" in
the top-level README.

## Notes

- **Downloading only part of it is fine.** The scripts skip missing files, so
  one dataset is enough to get started.
- **Renaming is not required.** If `<transport>_flows_payload1500.pkl` is
  absent, any single `<transport>_*payload1500*.pkl` in `packets_labeled/` is
  picked up automatically.
- **Rebuilding from raw PCAPs?** Then also create `pcaps/` and `csv/` inside
  each dataset directory, and follow the construction stages in the top-level
  README.
- Everything you place here is git-ignored, so downloaded data will never be
  committed by accident.
