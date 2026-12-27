"""
Unified command-line interface for ShieldEdge.

Detection (URL / SMS / network flow / QR) -> decision engine -> on-device
Llama explanation (ExecuTorch) + vetted remediation playbook -> local,
hash-only SQLite audit log.
"""

import argparse
import os
import platform
import statistics
import sys
import time

import psutil

from shieldedge.decision_engine import DecisionEngine
from shieldedge.device import device_name
from shieldedge.llama_runner import LlamaAdvisoryRunner
from shieldedge.network_detector import NetworkDetector
from shieldedge.prompt_constructor import construct_prompt
from shieldedge.sms_detector import SMSDetector
from shieldedge.storage import AlertLogger
from shieldedge.url_detector import URLDetector

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
URL_MODEL_PATH = os.path.join(BASE_DIR, "models", "url_model.joblib")
SMS_MODEL_PATH = os.path.join(BASE_DIR, "models", "sms_pipeline.joblib")
NET_MODEL_PATH = os.path.join(BASE_DIR, "models", "network_model.joblib")

RED, YELLOW, GREEN, DIM, BOLD, RESET = "\033[91m", "\033[93m", "\033[92m", "\033[2m", "\033[1m", "\033[0m"
if not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
    RED = YELLOW = GREEN = DIM = BOLD = RESET = ""

BANNER = r"""
  ____  _     _      _     _ _____    _
 / ___|| |__ (_) ___| | __| | ____|__| | __ _  ___
 \___ \| '_ \| |/ _ \ |/ _` |  _| / _` |/ _` |/ _ \
  ___) | | | | |  __/ | (_| | |__| (_| | (_| |  __/
 |____/|_| |_|_|\___|_|\__,_|_____\__,_|\__, |\___|
                                        |___/
 On-device threat, phishing & scam detection  |  PS3, Bharat AI-SoC Challenge
"""


def verdict_label(verdict: str) -> str:
    if verdict in {"PHISHING", "SCAM", "ANOMALY"}:
        return f"{RED}{BOLD}[!] {verdict}{RESET}"
    if verdict == "SUSPICIOUS":
        return f"{YELLOW}{BOLD}[?] {verdict}{RESET}"
    return f"{GREEN}{BOLD}[OK] {verdict}{RESET}"


def timed(detect, *args, **kwargs):
    t0 = time.perf_counter()
    result = detect(*args, **kwargs)
    result["latency_ms"] = (time.perf_counter() - t0) * 1000
    return result


def run_pipeline(detection_result, engine, runner, logger, use_llm=True, quiet=False, lang="en"):
    ev = engine.evaluate(detection_result)

    print("\n" + "=" * 64)
    print(f"VERDICT:     {verdict_label(ev['verdict'])}")
    print(f"CONFIDENCE:  {ev['confidence'] * 100:.1f}%")
    print(f"INPUT:       {ev['input_type']}  {DIM}{ev['input_summary']}{RESET}")
    if ev["signals"]:
        print("\nSIGNALS:")
        for s in ev["signals"]:
            print(f"  - {s}")
    print("=" * 64)

    advisory_text = ""
    if ev["requires_advisory"] and not quiet:
        if lang != "en":
            adv = runner.template_advisory(ev, lang=lang)
            print(f"\n{BOLD}Explanation{RESET} {DIM}({adv['source']}; Llama 1B is not used for Hindi/Hinglish){RESET}")
            print(adv["explanation"])
        elif use_llm and runner.has_executorch:
            print(f"\n{BOLD}Explanation{RESET} {DIM}(Llama 3.2 1B on-device via ExecuTorch, {runner.model_name}){RESET}")
            adv = runner.generate_advisory(ev, construct_prompt(ev), stream=lambda s: print(s, end="", flush=True))
            print()
            if not adv["source"].startswith("Llama"):
                print(f"{YELLOW}[fallback] {adv['source']}{RESET}")
                print(adv["explanation"])
        else:
            if use_llm:
                print(f"{DIM}(ExecuTorch model/runner not found - using template explanation){RESET}")
            adv = runner.template_advisory(ev)
            print(f"\n{BOLD}Explanation{RESET} {DIM}({adv['source']}){RESET}")
            print(adv["explanation"])

        print(f"\n{BOLD}What to do{RESET} {DIM}(vetted ShieldEdge playbook){RESET}")
        for i, step in enumerate(adv["remediation"], 1):
            print(f"  {i}. {step}")
        print(f"\n{DIM}Note: {adv.get('caveat') or ev['caveat']}{RESET}")
        advisory_text = adv["advisory"]

        m = adv.get("metrics")
        if m:
            print(f"\n{DIM}[ExecuTorch] load {m['model_load_ms']} ms | TTFT {m['ttft_ms']} ms | "
                  f"prefill {m['prefill_tok_s']:.1f} tok/s | decode {m['decode_tok_s']:.1f} tok/s | "
                  f"{m['prompt_tokens']}+{m['generated_tokens']} tokens{RESET}")
        print("=" * 64)

    alert_id = logger.log_alert(ev["input_type"], str(detection_result.get("input", "")),
                                ev["verdict"], ev["confidence"], advisory_text)
    rss = psutil.Process().memory_info().rss / 2**20
    latency = f"Detection {detection_result['latency_ms']:.1f} ms | " if "latency_ms" in detection_result else ""
    print(f"{DIM}{latency}Python RSS {rss:.0f} MB | alert #{alert_id} "
          f"(mark as safe: --mark-safe {alert_id}){RESET}")
    return ev


def run_benchmark(url_det, sms_det, net_det, n=200):
    cases = {
        "URL": (url_det.predict, "http://sbi-net-banking-update.xyz/login"),
        "SMS": (sms_det.predict, "Your SBI account is blocked. Update KYC immediately at http://sbi-kyc.top"),
        "Network": (net_det.predict_flow, {"dst_port": 4444, "byte_rate": 2_000_000, "packet_rate": 800}),
    }
    print(f"\nDetection latency benchmark on: {device_name()} ({platform.machine()})")
    print(f"{n} timed calls per detector after 10 warm-up calls\n")
    print(f"{'Detector':<10} {'mean ms':>9} {'std ms':>9} {'p95 ms':>9}")
    for name, (fn, arg) in cases.items():
        for _ in range(10):
            fn(arg)
        times = []
        for _ in range(n):
            t = time.perf_counter()
            fn(arg)
            times.append((time.perf_counter() - t) * 1000)
        times.sort()
        print(f"{name:<10} {statistics.mean(times):9.3f} {statistics.stdev(times):9.3f} {times[int(0.95 * n)]:9.3f}")
    print(f"\nPython process RSS with all three detectors loaded: {psutil.Process().memory_info().rss / 2**20:.0f} MB")


def use_baseline(net_det, disabled=False):
    """Switch to the learned network baseline (own traffic only, never the CIC-IDS evaluation)."""
    if disabled:
        return
    from shieldedge.baseline import load_baseline

    info = load_baseline(net_det)
    if info:
        print(f"{DIM}Using your network baseline from {info['created']} ({info['local_flows']} flows; "
              f"--no-baseline to ignore).{RESET}")
    return info


def make_beacon_detector(info):
    """Beacon alerts need the baseline's list of normal series; without it they would cry wolf."""
    from shieldedge.beacon import BeaconDetector

    if not info or not info.get("known_series"):
        print(f"{YELLOW}--beacons needs a network baseline learned with this version (--learn-baseline); "
              f"beacon alerts are off.{RESET}")
        return None
    print(f"{DIM}Beacon alerts on: new clockwork-regular connections from a single device.{RESET}")
    return BeaconDetector(info["known_series"])


def learn_network_baseline(path, net_det):
    from shieldedge.baseline import learn_baseline, save_baseline
    from shieldedge.flow_meter import pcap_to_flows

    if not os.path.isfile(path):
        sys.exit(f"Capture not found: {path}")
    flows = pcap_to_flows(path)
    try:
        bundle = learn_baseline(net_det, flows, source=path)
    except ValueError as exc:
        sys.exit(f"Baseline not created: {exc}")
    info = bundle["meta"]["baseline"]
    out = save_baseline(bundle)
    print(f"Learned {info['local_flows']} flows of normal traffic from {os.path.basename(path)}.")
    if info["excluded_scanners"]:
        print(f"{YELLOW}Left out all traffic from {', '.join(info['excluded_scanners'])}: it scanned other devices "
              f"during the capture.{RESET}")
    print(f"On {info['holdout_flows']} held-back flows from the same capture, flagged share went from "
          f"{info['flagged_before']:.1%} to {info['flagged_after']:.1%}.")
    print(f"Saved to {out} (this device only). Anything in the capture now counts as normal, so record it "
          "while nothing suspicious is happening.")


def run_live(source, net_det, engine, runner, logger, lang="en", beacon=None, dns=None):
    """Live guardian: print a line per flagged flow and per scan alert, as flows finish."""
    import dpkt

    from shieldedge.live import LiveGuardian, capture_error_hint, open_source

    stream, proc = open_source(source)
    print(f"{BOLD}ShieldEdge live guardian{RESET} {DIM}- reading {source}; Ctrl+C to stop. Packets stay on this device.{RESET}")

    def on_flow(r):
        if r["verdict"] == "SAFE":
            return
        logger.log_alert("NETWORK_FLOW", r["input"], r["verdict"], r["confidence"])
        print(f"{time.strftime('%H:%M:%S')}  {verdict_label(r['verdict']):<12} {r['confidence'] * 100:5.1f}%  "
              f"{r.get('endpoints', '')}  {DIM}{r['flow_summary']}{RESET}")

    def on_alert(a):
        logger.log_alert(a.get("input_type", "NETWORK_FLOW"), a["input"], a["verdict"], a["confidence"])
        adv = runner.template_advisory(engine.evaluate(a), lang=lang)
        title = {"dns": "PHISHING SITE LOOKED UP", "beacon": "BEACON ALERT"}.get(a.get("kind"), "SCAN ALERT")
        print(f"\n{RED}{BOLD}{title}{RESET}  {a['flow_summary']}\n  {adv['explanation']}")
        for i, step in enumerate(adv["remediation"], 1):
            print(f"  {i}. {step}")
        print()

    try:
        stats = LiveGuardian(net_det, on_flow, on_alert, beacon=beacon, dns=dns).run(stream)
    except (ValueError, dpkt.UnpackError):  # no pcap header: tcpdump failed to start, or not a pcap stream
        if proc is not None:
            proc.wait(timeout=5)
            sys.exit(capture_error_hint(proc))
        sys.exit("Input is not a pcap stream (use tcpdump -w -, classic pcap format).")
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
    print(f"\n{DIM}{stats['packets']} packets, {stats['flows']} flows, {stats['flagged']} flagged, "
          f"{stats['scan_alerts']} scan alerts, {stats['dns_queries']} DNS lookups ({stats['dns_alerts']} "
          f"phishing).{RESET}")


def main():
    p = argparse.ArgumentParser(description="ShieldEdge: on-device threat, phishing & scam detection")
    g = p.add_argument_group("analysis")
    g.add_argument("--url", help="analyse a URL for phishing")
    g.add_argument("--sms", help="analyse SMS text for scam/smishing")
    g.add_argument("--flows", metavar="CSV", help="analyse a pre-captured flow CSV (CICFlowMeter/CICIDS columns), one verdict per row")
    g.add_argument("--pcap", metavar="FILE", help="build flows from a packet capture (.pcap/.pcapng) and analyse each one")
    g.add_argument("--live", metavar="SOURCE",
                   help="live guardian: '-' reads a pcap stream from stdin (sudo tcpdump -i wlan0 -U -w - | ... --live -), "
                        "a path reads a capture file or FIFO, an interface name (e.g. wlan0) starts tcpdump itself")
    g.add_argument("--learn-baseline", metavar="PCAP",
                   help="learn this network's normal traffic from a capture (record ~10 min while nothing unusual "
                        "happens); --live and --pcap then use it")
    g.add_argument("--no-baseline", action="store_true", help="ignore the learned network baseline")
    g.add_argument("--beacons", action="store_true",
                   help="with --live/--family: also alert on new clockwork-regular connections (possible malware "
                        "calling home); needs a learned baseline; experimental")
    g.add_argument("--flow", nargs=3, metavar=("DST_PORT", "BYTE_RATE", "PKT_RATE"),
                   help="quick single-flow check from 3 numbers (other features unknown; prefer --flows)")
    g.add_argument("--qr", help="decode a QR code image and analyse any URL in it")
    g.add_argument("--fast", "--no-llm", dest="fast", action="store_true", help="skip Llama; use the template explanation")
    g.add_argument("--sender", help="with --sms: who sent it (registered header like VM-SBIINB, or a mobile number)")
    g.add_argument("--lang", choices=("en", "hi", "hinglish"), default="en",
                   help="language of the explanation and steps (hi/hinglish use vetted templates, not Llama)")
    g.add_argument("--max-rows", type=int, default=50, help="max rows printed for --flows (default 50)")
    t = p.add_argument_group("tools")
    t.add_argument("--alerts", action="store_true", help="show the recent local audit log")
    t.add_argument("--mark-safe", type=int, metavar="ID", help="mark alert ID as a false positive")
    t.add_argument("--clear-logs", action="store_true", help="delete all locally stored alerts")
    t.add_argument("--benchmark", action="store_true", help="detector latency benchmark")
    t.add_argument("--dashboard", action="store_true", help="terminal dashboard of the audit log")
    t.add_argument("--web", action="store_true",
                   help="start the local web dashboard (live feed, Llama explanations, device stats)")
    t.add_argument("--no-replay", action="store_true", help="web dashboard without the dataset replay feed (use with --live SOURCE to show only your own traffic)")
    t.add_argument("--serve", action="store_true", help="start the local REST API")
    t.add_argument("--family", action="store_true",
                   help="family phone check: a page on the home Wi-Fi where anyone can check a message from their phone")
    t.add_argument("--shield", action="store_true",
                   help="with --family: scam shield, answer the home's DNS and block scam domains before they open "
                        "(set this device as the router's DNS server)")
    t.add_argument("--shield-port", type=int, default=53, help="DNS port for --shield (default 53)")
    t.add_argument("--pin", help="household PIN for --family (default: a random 6-digit PIN printed at start)")
    t.add_argument("--tls", nargs=2, metavar=("CERT", "KEY"), help="serve --family over HTTPS (enables Android share)")
    t.add_argument("--host", default=None,
                   help="bind address (default 127.0.0.1 for --web/--serve, local only; 0.0.0.0 for --family, home network)")
    t.add_argument("--port", type=int, default=None, help="port (default 8080 for --web, 5050 for --serve, 8090 for --family)")
    args = p.parse_args()

    if len(sys.argv) == 1:
        print(BANNER)
        p.print_help()
        return
    print(BANNER)

    logger = AlertLogger()
    if args.alerts:
        rows = logger.get_recent_alerts(15)
        print(f"{'ID':<5} {'Time (UTC)':<20} {'Type':<13} {'Verdict':<11} {'Conf':>6}  Feedback")
        for r in rows:
            print(f"{r[0]:<5} {r[1]:<20} {r[2]:<13} {r[3]:<11} {r[4] * 100:5.1f}%  {'marked safe' if r[5] else ''}")
        fb = logger.feedback_stats()
        print(f"\nFlagged: {fb['flagged']} | marked safe by user: {fb['marked_safe_by_user']}")
        print("Only SHA-256 hashes of inputs are stored - never the raw SMS/URL text.")
        return
    if args.mark_safe is not None:
        ok = logger.mark_false_positive(args.mark_safe)
        print(f"Alert #{args.mark_safe} marked as safe." if ok else f"No alert with id {args.mark_safe}.")
        return
    if args.clear_logs:
        print(f"Deleted {logger.clear()} stored alerts.")
        return
    if args.dashboard:
        from shieldedge.dashboard import show_dashboard
        show_dashboard()
        return
    if args.family:
        from shieldedge.family import run as run_family
        run_family(host=args.host or "0.0.0.0", port=args.port or 8090, pin=args.pin, tls=args.tls,
                   live=args.live, baseline=not args.no_baseline, beacons=args.beacons,
                   shield_port=args.shield_port if args.shield else None)
        return
    if args.host is None:
        args.host = "127.0.0.1"
    if args.web:
        from shieldedge.web_dashboard import run
        run(host=args.host, port=args.port or 8080, replay=not args.no_replay, live=args.live,
            baseline=not args.no_baseline)
        return
    if args.serve:
        from shieldedge.api_server import app
        port = args.port or 5050
        print(f"[ShieldEdge API] http://{args.host}:{port}  (POST /analyze/url|sms|flow, GET /alerts /stats /health)")
        app.run(host=args.host, port=port, debug=False)
        return

    # Reading a model takes seconds, so load only what this command uses
    url_det = URLDetector(URL_MODEL_PATH) if args.benchmark or args.url or args.live or args.qr else None
    sms_det = SMSDetector(SMS_MODEL_PATH) if args.benchmark or args.sms else None
    net_det = (NetworkDetector(NET_MODEL_PATH)
               if args.benchmark or args.flow or args.learn_baseline or args.live or args.flows or args.pcap else None)
    engine = DecisionEngine()
    runner = LlamaAdvisoryRunner()
    use_llm = not args.fast

    if args.benchmark:
        run_benchmark(url_det, sms_det, net_det)
    elif args.url:
        run_pipeline(timed(url_det.predict, args.url), engine, runner, logger, use_llm, lang=args.lang)
    elif args.sms:
        run_pipeline(timed(sms_det.predict, args.sms, sender=args.sender), engine, runner, logger, use_llm, lang=args.lang)
    elif args.flow:
        print(f"{YELLOW}Note: only port, byte rate and packet rate are known; for full analysis use --flows <csv>.{RESET}")
        flow = {"dst_port": int(args.flow[0]), "byte_rate": float(args.flow[1]), "packet_rate": float(args.flow[2])}
        run_pipeline(timed(net_det.predict_flow, flow), engine, runner, logger, use_llm, lang=args.lang)
    elif args.learn_baseline:
        learn_network_baseline(args.learn_baseline, net_det)
    elif args.live:
        info = use_baseline(net_det, args.no_baseline)
        beacon = make_beacon_detector(info) if args.beacons else None
        from shieldedge.dns_watch import DnsWatch
        run_live(args.live, net_det, engine, runner, logger, args.lang, beacon, DnsWatch(url_det))
    elif args.flows or args.pcap:
        host_alerts = []
        if args.pcap:
            if not os.path.isfile(args.pcap):
                sys.exit(f"Capture not found: {args.pcap}")
            use_baseline(net_det, args.no_baseline)
            results, host_alerts = net_det.analyse_pcap(args.pcap)
        else:
            results = net_det.predict_csv(args.flows)
        if not results:
            print("No TCP/UDP flows found.")
            return
        flagged = [r for r in results if r["verdict"] != "SAFE"]
        has_truth = any("label" in r for r in results)
        print(f"\n{'Row':>5}  {'Verdict':<12} {'Conf':>6}  {'Dataset label' if has_truth else '':<20}Flow")
        for r in results[: args.max_rows]:
            truth = r.get("label", "")[:18]
            print(f"{r['row']:>5}  {verdict_label(r['verdict']):<12} {r['confidence'] * 100:5.1f}%  {truth:<20}{r['flow_summary']}")
        if len(results) > args.max_rows:
            print(f"  ... {len(results) - args.max_rows} more rows")
        print(f"\n{len(flagged)} of {len(results)} flows flagged.")
        for r in flagged:
            logger.log_alert("NETWORK_FLOW", r["input"], r["verdict"], r["confidence"])
        if host_alerts:
            print(f"\n{BOLD}Scan / sweep alerts{RESET} {DIM}(patterns across flows from one device){RESET}")
            for a in host_alerts:
                print(f"  - {a['signals'][0]}")
                logger.log_alert("NETWORK_FLOW", a["input"], a["verdict"], a["confidence"])
            strongest = max(host_alerts, key=lambda a: a["count"])
            print(f"\nStrongest scan alert: {strongest['flow_summary']}")
            run_pipeline(strongest, engine, runner, logger, use_llm, lang=args.lang)
        elif flagged:
            worst = max(flagged, key=lambda r: r["confidence"])
            print(f"\nMost anomalous flow: row {worst['row']}")
            run_pipeline(worst, engine, runner, logger, use_llm, lang=args.lang)
    elif args.qr:
        from shieldedge.qr_scanner import QRScanner, print_scan_result
        scan = QRScanner(url_det).scan(args.qr)
        print_scan_result(scan)
        for r in scan.get("results", []):
            if r.get("is_url") and r.get("url_analysis", {}).get("verdict") in {"PHISHING", "SUSPICIOUS"}:
                run_pipeline(timed(url_det.predict, r["raw_data"]), engine, runner, logger, use_llm, lang=args.lang)
    else:
        p.print_help()


if __name__ == "__main__":
    main()
