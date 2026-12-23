import os

# Never let a learned network baseline on this machine change test results.
os.environ.setdefault("SHIELDEDGE_BASELINE", os.path.join(os.path.dirname(__file__), "_no_baseline.joblib"))
# Never let tests read or write the household scam list of this machine.
import tempfile as _tempfile  # noqa: E402

os.environ.setdefault("SHIELDEDGE_HOUSEHOLD", os.path.join(_tempfile.mkdtemp(), "household_scams.json"))
# ...and never the family timeline / device names of this machine.
os.environ.setdefault("SHIELDEDGE_FAMILY_STATE", _tempfile.mkdtemp())


import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def _own_family_state(tmp_path, monkeypatch):
    """Each test starts with an empty family timeline and no device names."""
    d = tmp_path / "family_state"
    d.mkdir()
    monkeypatch.setenv("SHIELDEDGE_FAMILY_STATE", str(d))
