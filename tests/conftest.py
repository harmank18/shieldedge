import os

# Never let a learned network baseline on this machine change test results.
os.environ.setdefault("SHIELDEDGE_BASELINE", os.path.join(os.path.dirname(__file__), "_no_baseline.joblib"))
# Never let tests read or write the household scam list of this machine.
import tempfile as _tempfile  # noqa: E402

os.environ.setdefault("SHIELDEDGE_HOUSEHOLD", os.path.join(_tempfile.mkdtemp(), "household_scams.json"))
