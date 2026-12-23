"""
Evaluate the SMS detector on the team-collected Indian SMS test set.

Input : data/collected/test.csv (from data/collection/prepare.py) or a CSV given as argument
Output: results/sms_collected_eval.json - aggregate numbers only, never message text
Usage : python models/eval_collected_sms.py [path/to/test.csv]
"""

import json
import os
import sys

import pandas as pd

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)
from shieldedge.anonymise import rehydrate  # noqa: E402
from shieldedge.sms_detector import SMSDetector  # noqa: E402


def rates(df) -> dict:
    scam, ham = df[df.label == "scam"], df[df.label == "ham"]
    return {"n": len(df), "scam": len(scam), "ham": len(ham),
            "recall_scam": round(float(scam.flagged.mean()), 3) if len(scam) else None,
            "recall_scam_strict": round(float((scam.verdict == "SCAM").mean()), 3) if len(scam) else None,
            "false_alarm_rate": round(float(ham.flagged.mean()), 3) if len(ham) else None}


def evaluate(path: str, det: SMSDetector) -> dict:
    df = pd.read_csv(path, dtype=str).fillna("")
    df["verdict"] = [det.predict(rehydrate(t))["verdict"] for t in df.message]
    df["flagged"] = df.verdict != "SAFE"  # SUSPICIOUS or SCAM
    out = {"overall": rates(df),
           "by_language": {k: rates(g) for k, g in df.groupby("language")},
           "by_category": {k: rates(g) for k, g in df.groupby("category")}}
    return out


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(BASE, "data", "collected", "test.csv")
    if not os.path.exists(path):
        sys.exit(f"{path} not found - run data/collection/prepare.py first")
    res = evaluate(path, SMSDetector(os.path.join(BASE, "models", "sms_pipeline.joblib")))
    os.makedirs(os.path.join(BASE, "results"), exist_ok=True)
    out = os.path.join(BASE, "results", "sms_collected_eval.json")
    json.dump(res, open(out, "w"), indent=1)
    print(json.dumps(res["overall"], indent=1), "\nwrote", out)


if __name__ == "__main__":
    main()
