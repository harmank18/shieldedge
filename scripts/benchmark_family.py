"""
How long does a family member wait for an answer? Times the family page's /api/check and
/api/check-qr handlers (same code as the real server, called in-process, so network time on the
home Wi-Fi is not included: add ~5-30 ms on a typical home network).

Usage : python scripts/benchmark_family.py [--repeats 30]
Output: results/family_benchmark_<device>.json and .md   (run again on the Raspberry Pi 5)
"""
import argparse, io, json, os, statistics, sys, tempfile, time

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)
import qrcode  # noqa: E402
from shieldedge.decision_engine import DecisionEngine  # noqa: E402
from shieldedge.device import device_info, device_slug  # noqa: E402
from shieldedge.family import create_family_app  # noqa: E402
from shieldedge.llama_runner import LlamaAdvisoryRunner  # noqa: E402
from shieldedge.sms_detector import SMSDetector  # noqa: E402
from shieldedge.storage import AlertLogger  # noqa: E402
from shieldedge.url_detector import URLDetector  # noqa: E402

CASES = {
    "Hindi scam SMS": "आपका SBI खाता आज ब्लॉक हो जाएगा। तुरंत पैन अपडेट करें: http://sbi-pan-seva.top",
    "Hinglish scam SMS": "Aapka SBI khata band ho jayega. Turant KYC update karo: http://sbi-kyc-help.xyz",
    "English genuine bank SMS": "Rs.2,500.00 debited from A/c XX4521 to VPA zomato@icici. Not you? Call 18002586161 -HDFC Bank",
    "Phishing link": "http://sbi-net-banking-update.xyz/login",
    "UPI QR text": "upi://pay?pa=9876543210@ybl&pn=SBI%20Refund%20Desk&am=4999&tn=Receive%20your%20refund&cu=INR",
}


def timed(fn, n):
    t = []
    for _ in range(n):
        t0 = time.perf_counter(); fn(); t.append((time.perf_counter() - t0) * 1000)
    t.sort()
    return {"median_ms": round(statistics.median(t), 1), "p95_ms": round(t[int(0.95 * (len(t) - 1))], 1),
            "max_ms": round(t[-1], 1)}


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--repeats", type=int, default=30); a = ap.parse_args()
    tmp = tempfile.mkdtemp()
    t0 = time.perf_counter()
    app = create_family_app(URLDetector(os.path.join(BASE, "models", "url_model.joblib")),
                            SMSDetector(os.path.join(BASE, "models", "sms_pipeline.joblib")), DecisionEngine(),
                            LlamaAdvisoryRunner(), AlertLogger(os.path.join(tmp, "a.db")), "482193")
    startup_ms = round((time.perf_counter() - t0) * 1000)
    c = app.test_client()
    res = {"device": device_info(), "startup_ms": startup_ms, "repeats": a.repeats, "cases": {}}
    for name, text in CASES.items():
        for lang in ("hi", "en"):
            c.post("/api/check", json={"text": text, "lang": lang})  # warm-up
            res["cases"][f"{name} ({lang})"] = timed(lambda: c.post("/api/check", json={"text": text, "lang": lang}), a.repeats)
    img = os.path.join(tmp, "qr.png")
    qrcode.make(CASES["UPI QR text"]).save(img)
    data = open(img, "rb").read()
    up = lambda: c.post("/api/check-qr", data={"lang": "hi", "image": (io.BytesIO(data), "qr.png")},
                        content_type="multipart/form-data")
    up()
    res["cases"]["QR photo upload, decode and check (hi)"] = timed(up, a.repeats)
    os.makedirs(os.path.join(BASE, "results"), exist_ok=True)
    stem = os.path.join(BASE, "results", f"family_benchmark_{device_slug()}")
    json.dump(res, open(stem + ".json", "w"), indent=1, ensure_ascii=False)
    md = [f"# Family check speed: {device_slug()}", "", f"Server start-up (models loaded): {startup_ms} ms. "
          f"{a.repeats} timed requests per row, in-process (home Wi-Fi adds ~5-30 ms).", "",
          "| Request | Median | 95th percentile | Max |", "|---|---|---|---|"]
    md += [f"| {k} | {v['median_ms']} ms | {v['p95_ms']} ms | {v['max_ms']} ms |" for k, v in res["cases"].items()]
    open(stem + ".md", "w").write("\n".join(md) + "\n")
    print("\n".join(md))


if __name__ == "__main__":
    main()
