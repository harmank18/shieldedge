"""
Turn collected SMS into an anonymised, validated, contributor-split dataset.

Input : data/collected/raw/*.csv  (columns of data/collection/template.csv; message may still be raw)
        optional data/collected/names.txt - one name per line (family names etc.) to remove
Output: data/collected/anonymised.csv, train.csv, test.csv  - all in data/collected/, which git ignores
        data/collected/needs_review.csv - rows refused (personal data left, bad label/fields)

The split is by contributor, so no one's messages are in both train and test.
Usage: python data/collection/prepare.py [--test-share 0.5] [--seed 0]
"""

import argparse
import glob
import os
import sys

import pandas as pd

BASE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, BASE)
from shieldedge.anonymise import anonymise, find_pii  # noqa: E402

COLLECTED = os.path.join(BASE, "data", "collected")
COLUMNS = ["message", "label", "category", "language", "contributor", "received", "notes"]
LABELS = {"scam", "ham"}
LANGUAGES = {"en", "hinglish", "hi", "mixed", "other"}
CATEGORIES = {"bank_alert", "otp", "delivery", "kyc", "bill_threat", "lottery_reward", "job_task", "loan",
              "refund_wrong_payment", "govt_police", "telecom", "promo", "personal", "other"}


def check_row(r) -> list:
    problems = []
    if r["label"] not in LABELS:
        problems.append(f"label must be one of {sorted(LABELS)}")
    if r["language"] not in LANGUAGES:
        problems.append(f"language must be one of {sorted(LANGUAGES)}")
    if r["category"] not in CATEGORIES:
        problems.append(f"category must be one of {sorted(CATEGORIES)}")
    if not r["contributor"] or r["contributor"] == "EXAMPLE":
        problems.append("contributor code missing (or example row)")
    if len(r["message"]) < 5:
        problems.append("message empty")
    problems += [f"personal data left: {p}" for p in find_pii(r["message"])]
    return problems


def prepare(raw_dir: str, out_dir: str, names=(), test_share=0.5, seed=0) -> dict:
    files = sorted(glob.glob(os.path.join(raw_dir, "*.csv")))
    if not files:
        raise SystemExit(f"no CSV files in {raw_dir} (copy data/collection/template.csv there and fill it in)")
    df = pd.concat([pd.read_csv(f, dtype=str).fillna("") for f in files], ignore_index=True)
    missing = [c for c in COLUMNS if c not in df.columns]
    if missing:
        raise SystemExit(f"missing columns: {missing}")
    df = df[COLUMNS].apply(lambda col: col.str.strip())
    for c in ("label", "category", "language"):
        df[c] = df[c].str.lower()
    df["message"] = df["message"].map(lambda t: anonymise(t, names))
    df["problems"] = df.apply(lambda r: "; ".join(check_row(r)), axis=1)
    bad, good = df[df.problems != ""], df[df.problems == ""].drop(columns="problems")
    before = len(good)
    good = good.drop_duplicates("message")

    contributors = sorted(good.contributor.unique())
    rng = pd.Series(contributors).sample(frac=1.0, random_state=seed).tolist()
    test_c, n = set(), 0
    for c in rng:  # fill the test side contributor by contributor up to the requested share of messages
        if n >= test_share * len(good) or len(test_c) == len(rng) - 1:
            break
        test_c.add(c)
        n += (good.contributor == c).sum()
    test, train = good[good.contributor.isin(test_c)], good[~good.contributor.isin(test_c)]

    os.makedirs(out_dir, exist_ok=True)
    good.to_csv(os.path.join(out_dir, "anonymised.csv"), index=False)
    train.to_csv(os.path.join(out_dir, "train.csv"), index=False)
    test.to_csv(os.path.join(out_dir, "test.csv"), index=False)
    bad.to_csv(os.path.join(out_dir, "needs_review.csv"), index=False)
    return {"rows": len(df), "kept": len(good), "duplicates": before - len(good), "needs_review": len(bad),
            "train": len(train), "test": len(test), "contributors": len(contributors),
            "scam_share": round(float((good.label == "scam").mean()), 3) if len(good) else 0.0}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--test-share", type=float, default=0.5)
    ap.add_argument("--seed", type=int, default=0)
    a = ap.parse_args()
    names_file = os.path.join(COLLECTED, "names.txt")
    names = open(names_file, encoding="utf-8").read().splitlines() if os.path.exists(names_file) else []
    stats = prepare(os.path.join(COLLECTED, "raw"), COLLECTED, names, a.test_share, a.seed)
    print(stats)
    if stats["needs_review"]:
        print("Fix the rows in data/collected/needs_review.csv (see the 'problems' column) and run again.")


if __name__ == "__main__":
    main()
