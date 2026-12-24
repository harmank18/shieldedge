"""Each model file is read once per process and shared: reading takes seconds, and the family server uses the
URL model in several places. Treat a loaded model as read-only (baseline.py builds a new bundle instead)."""

import os
from functools import lru_cache

import joblib


@lru_cache(maxsize=8)
def _load(path: str, mtime_ns: int, size: int):
    return joblib.load(path)


def load_model(path: str):
    st = os.stat(path)
    return _load(os.path.abspath(path), st.st_mtime_ns, st.st_size)
