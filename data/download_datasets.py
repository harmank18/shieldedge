"""
Reproducible dataset acquisition for ShieldEdge.

Every dataset used for training/evaluation is a public, labelled benchmark that
is downloaded (and cached) by this script - nothing here is generated:

  URL   Mitake/PhishingURLsANDBenignURLs (Hugging Face)      ~886k labelled URLs
  SMS   UCI SMS Spam Collection (Almeida & Hidalgo, 2011)    5,574 messages
  SMS   rasheq/scam-shield-sms (Hugging Face, CC BY 4.0): real smishing reports (IMC 2025,
        10,167 scams) + Mishra & Soni SMS phishing dataset (2022) + synthetic service
        messages; links/numbers already masked as <URL>, <PHONE_NUMBER>, ...
  SMS   Ridham115/indian-scam-sms-synthetic-audited (Hugging Face, CC BY 4.0): 1,580
        AI-generated Indian scam / genuine look-alike SMS in English, Hinglish, Hindi,
        Tamil, Telugu, Bengali, Marathi (partly human-audited) - always labelled synthetic
  NET   bvk/CICIDS-2017 (Hugging Face; improved CIC-IDS-2017 labels) Monday + Friday

Small team-authored India-specific sets live in data/curated/ and are clearly
marked as such; they are *not* downloaded here.

Usage:  python data/download_datasets.py          # fetch everything into the HF cache / data/raw
"""

import os
import urllib.request

DATA_DIR = os.path.dirname(os.path.abspath(__file__))
RAW_DIR = os.path.join(DATA_DIR, "raw")
CURATED_DIR = os.path.join(DATA_DIR, "curated")

MITAKE_REPO = ("Mitake/PhishingURLsANDBenignURLs", "PhishBenignDataset.csv")
CICIDS_REPO = "bvk/CICIDS-2017"
SMISHING_REPO = "rasheq/scam-shield-sms"
INDIAN_SMS_REPO = "Ridham115/indian-scam-sms-synthetic-audited"
# The exact versions our models and results come from. scam-shield-sms 2.0.0 (1 Dec 2026) added other sources and labels.
REVISIONS = {
    MITAKE_REPO[0]: "1f939bad78f95b470c5d058dfb23c7fce35275b7",
    CICIDS_REPO: "b9515d5c95c0c0e7312274760acff3d54fe5ff41",
    SMISHING_REPO: "08549fd9ca78fc14bd0f85fb07e7a7c8d7aca64e",  # 1.1.0
    INDIAN_SMS_REPO: "45e92c38ba20e973ef3ff5d1893a0a710f622018",
}
UCI_SMS_URL = "https://raw.githubusercontent.com/justmarkham/pycon-2016-tutorial/master/data/sms.tsv"  # mirror of UCI SMS Spam Collection


def _hf_file(repo_id: str, filename: str) -> str:
    from huggingface_hub import hf_hub_download

    return hf_hub_download(repo_id=repo_id, filename=filename, repo_type="dataset", revision=REVISIONS[repo_id])


def mitake_urls_path() -> str:
    """Path to the Mitake phishing/benign URL CSV (columns: url, label[0 benign, 1 phishing])."""
    return _hf_file(*MITAKE_REPO)


def cicids_path(day: str) -> str:
    """Path to a CICIDS-2017 day CSV ('monday' or 'friday')."""
    return _hf_file(CICIDS_REPO, f"{day}.csv")


def uci_sms_path() -> str:
    """Path to the UCI SMS Spam Collection as TSV (label<TAB>message)."""
    os.makedirs(RAW_DIR, exist_ok=True)
    path = os.path.join(RAW_DIR, "sms.tsv")
    if not os.path.exists(path):
        print(f"[SMS] downloading UCI SMS Spam Collection -> {path}")
        urllib.request.urlretrieve(UCI_SMS_URL, path)
    return path


def smishing_paths() -> dict:
    """rasheq/scam-shield-sms train/val/test CSVs (columns: text, label, source, scam_type)."""
    return {s: _hf_file(SMISHING_REPO, f"{s}.csv") for s in ("train", "val", "test")}


def indian_sms_path() -> str:
    """Ridham115 synthetic Indian SMS CSV (columns include text, label, language)."""
    return _hf_file(INDIAN_SMS_REPO, "data/synthetic_audited.csv")


def main():
    print("[URL]", mitake_urls_path())
    print("[SMS]", uci_sms_path())
    print("[SMS smishing]", smishing_paths())
    print("[SMS Indian synthetic]", indian_sms_path())
    for day in ("monday", "friday"):
        print(f"[NET:{day}]", cicids_path(day))
    print("All datasets available. Curated India-specific sets:", CURATED_DIR)


if __name__ == "__main__":
    main()
