"""
Two hours of simulated home traffic: who would a beacon detector flag?

Devices: 3 phones (browsing; Android/iOS push keep-alive about every 4-28 min with jitter), a smart
TV (telemetry exactly every 5 min to a vendor server, plus NTP), a laptop (browsing, a sync client
polling every 60 s), and one infected camera (beacon to its controller every 60 s +-5%, small fixed
size). Synthetic: real behaviour varies, so these numbers show the *shape* of the problem.

Run from the repo root: python experiments/beaconing/probe.py
"""
import json, os, random, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from beacon import candidates

rng = random.Random(0)
T0, DUR = 1_700_000_000.0, 2 * 3600
flows = []


def periodic(src, dst, port, period, jitter, size, size_jitter=0.05, start=None, proto=6, label=""):
    t = T0 + (start if start is not None else rng.uniform(0, period))
    while t < T0 + DUR:
        flows.append({"Src IP": src, "Dst IP": dst, "Dst Port": port, "Protocol": proto, "Timestamp": t,
                      "bytes": max(40, int(rng.gauss(size, size * size_jitter))), "label": label})
        t += period * (1 + rng.uniform(-jitter, jitter))


def browsing(src, rate_per_min):
    t = T0
    while t < T0 + DUR:
        t += rng.expovariate(rate_per_min / 60)
        flows.append({"Src IP": src, "Dst IP": f"142.250.{rng.randint(0, 40)}.{rng.randint(1, 254)}", "Dst Port": 443,
                      "Protocol": 6, "Timestamp": t, "bytes": rng.randint(2_000, 900_000), "label": "browsing"})


for i, phone in enumerate(["192.168.1.21", "192.168.1.22", "192.168.1.23"]):
    browsing(phone, 6)
    periodic(phone, "142.250.4.188", 5228, rng.choice([240, 540, 1680]), 0.25, 300, label="phone push (FCM)")
    periodic(phone, "17.57.146.20", 5223, 900, 0.30, 280, label="phone push (APNs)") if i == 2 else None
periodic("192.168.1.40", "52.10.20.30", 443, 300, 0.01, 1_200, label="TV telemetry")
periodic("192.168.1.40", "162.159.200.1", 123, 1024, 0.0, 90, proto=17, label="TV NTP")
browsing("192.168.1.30", 10)
periodic("192.168.1.30", "40.100.10.10", 443, 60, 0.08, 1_500, size_jitter=0.4, label="laptop sync client")
periodic("192.168.1.50", "45.61.136.77", 8443, 60, 0.05, 420, label="CAMERA MALWARE BEACON")

labels = {(f["Src IP"], f["Dst IP"], int(f["Dst Port"])): f["label"] for f in flows}
res = {}
for name, kw in {"plain": {}, "single_device_destinations": {"require_single_device": True}}.items():
    c = candidates(flows, **kw)
    res[name] = [dict(x, truth=labels[(x["src"], x["dst"], x["port"])]) for x in c]
    print(f"\n== {name}: {len(c)} flagged")
    for x in res[name]:
        print(f"  {x['truth']:<24} {x['src']} -> {x['dst']}:{x['port']}  every {x['period_s']} s  cv {x['cv']}  "
              f"bytes_cv {x['bytes_cv']}  fan_in {x['fan_in']}")
json.dump({"flows": len(flows), "results": res}, open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
          "results.json"), "w"), indent=1)

# Scenario B: the camera is infected after the first hour; the first hour is the learned baseline.
flows_b = [f for f in flows if not (f["label"] == "CAMERA MALWARE BEACON" and f["Timestamp"] < T0 + 3600)]
base = {(f["Src IP"], f["Dst IP"], int(f["Dst Port"])) for f in flows_b if f["Timestamp"] < T0 + 3600}
later = [f for f in flows_b if f["Timestamp"] >= T0 + 3600]
c = [x for x in candidates(later, require_single_device=True) if (x["src"], x["dst"], x["port"]) not in base]
res["new_since_baseline"] = [dict(x, truth=labels[(x["src"], x["dst"], x["port"])]) for x in c]
print(f"\n== new periodic series since the baseline hour: {len(c)} flagged")
for x in res["new_since_baseline"]:
    print(f"  {x['truth']:<24} {x['src']} -> {x['dst']}:{x['port']}  every {x['period_s']} s  cv {x['cv']}")
json.dump({"flows": len(flows), "results": res}, open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
          "results.json"), "w"), indent=1)
