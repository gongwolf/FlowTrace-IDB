"""Readers for the labeled packet-backed PKL files.

These files are written incrementally, so one file holds **many** concatenated
pickle objects rather than a single object:

    file  -> [batch, batch, ...]     # read every object until EOFError
    batch -> list of DataFrames      # one dump per flush interval
    df    -> one reconstructed flow; 1 row = 1 packet

A plain ``pickle.load()`` therefore returns only the first batch.

Prefer the streaming helpers (``iter_flows``, ``iter_batches``) for the large
files: the biggest TCP files expand to tens of gigabytes in memory, far more
than their on-disk size, so loading one whole is rarely what you want.
"""

import pickle


def iter_batches(path):
    """Yield each pickled batch in turn, holding only one batch in memory."""
    with open(path, "rb") as f:
        while True:
            try:
                yield pickle.load(f)
            except EOFError:
                break


def iter_flows(path, limit=None):
    """Yield per-flow DataFrames one at a time.

    This is the memory-safe way to walk a whole file. ``limit`` stops after that
    many flows, which is handy for inspecting a file or testing a pipeline
    before running it over the full benchmark.

        for flow in iter_flows(path, limit=100):
            ...   # flow is a DataFrame: 1 row = 1 packet
    """
    count = 0
    for batch in iter_batches(path):
        for flow in batch if isinstance(batch, (list, tuple)) else [batch]:
            yield flow
            count += 1
            if limit is not None and count >= limit:
                return


def load_flows(path, limit=None):
    """Return a list of per-flow DataFrames.

    Pass ``limit`` unless you are sure the file fits in memory; see the module
    docstring. Equivalent to ``list(iter_flows(path, limit))``.
    """
    return list(iter_flows(path, limit=limit))


def count_flows(path):
    """Count flows in a file without keeping any of them in memory."""
    return sum(1 for _ in iter_flows(path))


def load_all_pickles(path):
    """Load every object from a file containing multiple pickled objects.

    Reads the entire file into memory; use :func:`iter_batches` for the large
    TCP files.
    """
    return list(iter_batches(path))


def flatten_batches(batches):
    """Flatten ``[[df, df, ...], [df, ...]]`` into a single list of DataFrames."""
    flat = []
    for b in batches:
        if isinstance(b, (list, tuple)):
            flat.extend(b)
        else:
            flat.append(b)
    return flat
