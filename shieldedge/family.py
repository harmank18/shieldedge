"""
Family phone check: a page the Pi serves on the home Wi-Fi so anyone in the family can check a
suspicious SMS, WhatsApp forward or link from their own phone.

  python shieldedge.py --family            # http://<pi-address>:8090 on the home network, PIN printed at start
  python shieldedge.py --family --pin 4821 # choose the household PIN
  sudo tcpdump -i wlan0 -U -w - | python shieldedge.py --family --live -   # also watch the home Wi-Fi

Design:
  * One box, big text, English / हिंदी / Hinglish. Answers come from the same detectors and the
    vetted explanations and steps as the rest of ShieldEdge (no Llama, so the answer is instant).
  * Installable on the home screen (web manifest). Over HTTPS (--tls CERT KEY, with the local
    certificate trusted on the phone) Android also offers "Share -> ShieldEdge" for any text or
    link; over plain HTTP, paste into the box.
  * Home network only: nothing is sent to the internet. Anyone not on this device needs the
    household PIN (5 wrong tries per minute per address, then a pause). Only a hash of each
    checked message is logged, as everywhere else in ShieldEdge.
"""

import hashlib
import hmac
import ipaddress
import itertools
import json
import os
import re
import secrets
import tempfile
import threading
import time
from collections import defaultdict, deque
from urllib.parse import quote

from flask import Flask, abort, jsonify, make_response, redirect, request, send_file, send_from_directory

from shieldedge.dns_shield import allowed, lan_address
from shieldedge.i18n import LANGS

WEB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "family_web")
MAX_TEXT = 2000
MAX_IMAGE = 8 * 1024 * 1024
COOKIE = "se_family"
MAX_FAILS_PER_MIN = 5          # per address
MAX_FAILS_PER_MIN_TOTAL = 20   # whole household: several devices cannot multiply the guessing rate
MAX_PIXELS = 40_000_000        # refuse images that would decode to more than this (decompression bombs)


REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Where the Android app may be: copied to the Pi by scripts/copy_to_pi.sh, or built on this machine
APK_PLACES = (os.path.join(REPO, "models", "local", "ShieldEdge.apk"),
              os.path.join(REPO, "android", "ShieldEdgeCompanion", "app", "build", "outputs", "apk", "release", "app-release.apk"))


def find_apk():
    """The Android app to offer on the family page, or None when it has not been built."""
    return next((p for p in (os.environ.get("SHIELDEDGE_APK"), *APK_PLACES) if p and os.path.isfile(p)), None)


_BARE_CONTACT = re.compile(r"^\s*(?:(?:\+?91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}|[\w.\-]+@[a-z][a-z0-9]{1,15})\s*$", re.I)


def _bare_contact(text: str) -> bool:
    """Just a mobile number or a UPI ID, nothing else."""
    return bool(_BARE_CONTACT.match(text))


def looks_like_url(text: str) -> bool:
    return " " not in text and "\n" not in text and "." in text and len(text) <= 2048


def _body() -> dict:
    """The JSON object sent with this request ({} for anything else), without broken Unicode."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return {}
    return {k: v.encode("utf-8", "replace").decode() if isinstance(v, str) else v for k, v in data.items()}


def _is_loopback(addr: str) -> bool:
    try:
        return ipaddress.ip_address(addr).is_loopback
    except ValueError:
        return False


class HomeAlerts:
    """Recent alerts about the home network, kept in memory for the family page.

    Scan and sweep alerts are always kept. Single flows are kept only when the model calls them an
    ANOMALY *and* a concrete rule fired (for example a remote-access port), so ordinary unusual
    traffic does not alarm the family."""

    def __init__(self, maxlen: int = 50):
        self.items = deque(maxlen=maxlen)
        self.lock = threading.Lock()
        self.ids = itertools.count(1)
        self.status = {"running": False, "source": None, "baseline": None, "flows": 0}
        self._last_flow_alert = {}
        self._scanners = {}
        self._last_name_alert = {}
        self.allowed = set()  # sites the family unblocked (shared with the scam shield)
        self.shield = None    # DnsShield, set by start_shield
        self.events = None  # FamilyEvents, set by create_family_app

    # Signals that do not justify telling the family on their own: model-only scores, and the per-flow
    # scan rule (the scan detector reports the whole scan once instead of every probe).
    _NOT_ENOUGH = ("Traffic pattern is more unusual", "Only partial flow data", "Very short connection that was reset")
    REPEAT_S = 600

    def on_flow(self, det: dict) -> bool:
        """True when the family is told about it."""
        self.status["flows"] += 1
        if det["verdict"] != "ANOMALY" or not any(not s.startswith(self._NOT_ENOUGH) for s in det["signals"]):
            return False
        ends = det.get("endpoints", "")
        key = (ends.split(":")[0], ends.rsplit(":", 1)[-1])  # (source address, destination port)
        now = time.time()
        if now - self._scanners.get(key[0], 0) < self.REPEAT_S:
            return False  # already reported as part of this device's scan
        if now - self._last_flow_alert.get(key, 0) < self.REPEAT_S:
            return False
        self._last_flow_alert[key] = now
        self.add(det, "flow")
        return True

    def on_name(self, det: dict) -> bool:
        """A scam website was looked up. One tap causes several lookups (IPv4, IPv6, retries), and the shield and the
        Wi-Fi watch may both see them: tell the family once."""
        src, name, kind, now = det.get("src", ""), det["target"], det["kind"], time.time()
        if allowed(name, self.allowed):
            return False
        with self.lock:
            last_kind, last = self._last_name_alert.get((src, name), ("", 0))
            repeat = now - last < self.REPEAT_S
            if repeat and (last_kind == kind or last_kind == "blocked"):
                return False
            self._last_name_alert = {k: v for k, v in self._last_name_alert.items() if now - v[1] < self.REPEAT_S}
            self._last_name_alert[(src, name)] = (kind, now)
            seen = [a for a in self.items if repeat and a["kind"] == "dns" and a["det"].get("target") == name
                    and a["det"].get("src") == src]
            for a in seen:  # "looked up" becomes "blocked"
                self.items.remove(a)
        if seen and self.events is not None:
            self.events.forget("dns", src, [a["ts"] for a in seen])
        self.add(det, kind)
        return True

    def allow(self, name: str) -> bool:
        """The family says a blocked site is genuine. Only for sites ShieldEdge has just warned about."""
        name = name.lower().rstrip(".").removeprefix("www.")
        with self.lock:
            cards = [a for a in self.items if a["kind"] in ("blocked", "dns")
                     and a["det"].get("target", "").removeprefix("www.") == name]
            for a in cards:
                self.items.remove(a)
            if cards:
                self.allowed.add(name)
        if cards and self.shield is not None:
            self.shield.unblock(name)
        return bool(cards)

    def on_alert(self, det: dict) -> bool:
        if det.get("kind") in ("blocked", "dns") and det.get("target"):
            return self.on_name(det)
        src, now = det.get("src", ""), time.time()
        self._scanners[src] = now
        with self.lock:  # single-flow cards from the scanner are part of the scan: fold them in
            folded = [a for a in self.items if a["kind"] == "flow" and a["det"].get("endpoints", "").startswith(src + ":")
                      and now - a["ts"] < self.REPEAT_S]
            for a in folded:
                self.items.remove(a)
        if folded and self.events is not None:
            self.events.forget("flow", src, [a["ts"] for a in folded])
        self.add(det, det.get("kind", "scan"))
        return True

    def add(self, det: dict, kind: str):
        ts = time.time()
        with self.lock:
            self.items.append({"id": next(self.ids), "ts": ts, "kind": kind, "det": det})
        if self.events is not None:  # the family's "what ShieldEdge stopped" timeline
            src = det.get("src") or det.get("endpoints", "").split(":")[0]
            self.events.add(kind, src, det.get("target") or det.get("flow_summary", ""), ts=ts)

    def recent(self, since_id: int = 0) -> list:
        with self.lock:
            return [a for a in self.items if a["id"] > since_id]


def start_home_guard(source: str, home: HomeAlerts, logger, baseline: bool = True, beacons: bool = False):
    """Run the live guardian on `source` in a background thread, feeding `home`."""
    from shieldedge.live import LiveGuardian, capture_error_hint, open_source
    from shieldedge.network_detector import NetworkDetector

    models = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "models")
    net = NetworkDetector(os.path.join(models, "network_model.joblib"))
    info = {}
    if baseline:
        from shieldedge.baseline import load_baseline
        info = load_baseline(net) or {}
        home.status["baseline"] = info.get("created")
    beacon = None
    if beacons and info.get("known_series"):
        from shieldedge.beacon import BeaconDetector
        beacon = BeaconDetector(info["known_series"])
    elif beacons:
        print("[family] --beacons needs a learned network baseline (--learn-baseline); beacon alerts are off")

    def log_and(fn):
        def inner(det):
            if fn(det):
                logger.log_alert(det.get("input_type", "NETWORK_FLOW"), det["input"], det["verdict"], det["confidence"])
        return inner

    def work():
        wait = 10
        while True:
            started = time.time()
            if not watch():
                return
            # The Wi-Fi went down or tcpdump stopped: try again, less often while it keeps failing
            wait = 10 if time.time() - started > 300 else min(wait * 2, 300)
            time.sleep(wait)

    def watch() -> bool:
        """Watch until the capture ends; True if it can be started again (an interface, not a file)."""
        proc = None
        try:
            stream, proc = open_source(source)
            home.status.update(running=True, source=source)
            from shieldedge.dns_watch import DnsWatch
            from shieldedge.url_detector import URLDetector
            dns = DnsWatch(URLDetector(os.path.join(models, "url_model.joblib")))
            LiveGuardian(net, log_and(home.on_flow), log_and(home.on_alert), beacon=beacon, dns=dns).run(stream)
        except BaseException as exc:  # keep the phone page up whatever happens to the capture
            print(f"[family] home network watch stopped ({exc}).\n{capture_error_hint(proc) if proc else ''}")
        finally:
            home.status["running"] = False
            if proc is not None and proc.poll() is None:
                proc.terminate()
        return proc is not None

    t = threading.Thread(target=work, daemon=True)
    t.start()
    return t


SECRET_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "models", "local", "family_secret")


def _session_secret(path):
    """Per-device secret for login cookies, kept across restarts so phones stay logged in after a reboot.

    path=None gives a fresh in-memory secret (tests). Stored with mode 600 in models/local/ (git-ignored)."""
    if path is None:
        return secrets.token_bytes(32)
    try:
        with open(path, "rb") as fh:
            data = fh.read()
        if len(data) == 32:
            return data
    except OSError:
        pass
    data = secrets.token_bytes(32)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    return data


LOCAL_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "models", "local")
COLLECT_DIR = os.environ.get("SHIELDEDGE_COLLECT_DIR") or os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "collected", "raw")
_feedback_lock = threading.Lock()


def _bump_feedback(path, verdict: str, right: bool) -> dict:
    """Running right/wrong counts per verdict (no message text)."""
    with _feedback_lock:
        try:
            stats = json.load(open(path))
        except (OSError, ValueError):
            stats = {}
        row = stats.setdefault(verdict, {"right": 0, "wrong": 0})
        row["right" if right else "wrong"] += 1
        os.makedirs(os.path.dirname(path), exist_ok=True)
        json.dump(stats, open(path, "w"))
    return stats


def _save_anonymised(directory, text: str, verdict: str, right: bool) -> bool:
    """Append an anonymised copy with the family's label to the consent-based collection (data/collection format).

    Returns False (and stores nothing) if personal data is still detected after anonymising."""
    import csv
    from shieldedge.anonymise import anonymise, find_pii
    from shieldedge.sms_detector import HINDI_KEYWORDS, has_devanagari

    clean = anonymise(text)
    if find_pii(clean):
        return False
    flagged = verdict != "SAFE"
    label = ("scam" if flagged else "ham") if right else ("ham" if flagged else "scam")
    low = clean.lower()
    language = "hi" if has_devanagari(clean) else ("hinglish" if any(w in low for w in HINDI_KEYWORDS) else "en")
    path = os.path.join(directory, "family_page.csv")
    with _feedback_lock:
        os.makedirs(directory, exist_ok=True)
        new = not os.path.exists(path)
        with open(path, "a", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            if new:
                w.writerow(["message", "label", "category", "language", "contributor", "received", "notes"])
            w.writerow([clean, label, "other", language, "HOME", time.strftime("%Y-%m"),
                        f"family page; ShieldEdge said {verdict}; family said {'right' if right else 'wrong'}"])
    return True


def create_family_app(url_det, sms_det, engine, runner, logger, pin: str, home: HomeAlerts = None,
                      secret_path: str = None, feedback_path: str = None, collect_dir: str = None,
                      household_path: str = None, events_dir: str = None) -> Flask:
    app = Flask(__name__, static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = MAX_IMAGE + 64 * 1024
    secret = _session_secret(secret_path)
    feedback_path = feedback_path or os.path.join(LOCAL_DIR, "family_feedback.json")
    from shieldedge.household import HouseholdList, apply as apply_household
    household = HouseholdList(household_path)
    from shieldedge.family_events import FamilyEvents
    events = FamilyEvents(events_dir)
    if home is not None:
        with home.lock:  # alerts raised before the page started still belong on the timeline
            early = list(home.items)
        for a in early:
            src = a["det"].get("src") or a["det"].get("endpoints", "").split(":")[0]
            events.add(a["kind"], src, a["det"].get("target") or a["det"].get("flow_summary", ""), ts=a["ts"])
        home.events = events
        home.allowed.update(events.allowed)

    def with_household(det: dict, text: str, verdict_if_known: str) -> dict:
        """Flag at once anything containing a contact point the family already confirmed as a scam."""
        return apply_household(det, household.matches(text), verdict_if_known)
    collect_dir = collect_dir or COLLECT_DIR
    token = hmac.new(secret, pin.encode(), hashlib.sha256).hexdigest()  # changes when the PIN changes
    # Lets the Android app recognise this device before it sends anything (see /api/hello); given out only after the PIN
    app_key = hmac.new(secret, b"app:" + pin.encode(), hashlib.sha256).hexdigest()
    fails = defaultdict(deque)

    def authed() -> bool:
        if _is_loopback(request.remote_addr or ""):
            return True
        return hmac.compare_digest(request.cookies.get(COOKIE, ""), token)

    @app.after_request
    def headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = ("default-src 'self'; img-src 'self' data:; "
                                                   "style-src 'self'; script-src 'self'; connect-src 'self'; "
                                                   "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        resp.headers["X-Frame-Options"] = "DENY"
        return resp

    @app.route("/")
    def index():
        return send_from_directory(WEB_DIR, "index.html")

    @app.route("/static/<path:name>")
    def static_files(name):
        return send_from_directory(WEB_DIR, name)

    @app.route("/sw.js")
    def service_worker():
        resp = make_response(send_from_directory(WEB_DIR, "sw.js"))
        resp.headers["Service-Worker-Allowed"] = "/"
        return resp

    @app.route("/manifest.webmanifest")
    def manifest():
        data = {
            "name": "ShieldEdge - check a message", "short_name": "ShieldEdge", "start_url": "/",
            "display": "standalone", "background_color": "#0b1016", "theme_color": "#0b1016",
            "icons": [{"src": "/static/icon.svg", "sizes": "any", "type": "image/svg+xml", "purpose": "any"}],
            # Android share sheet -> GET /share?title=&text=&url=  (needs HTTPS to be offered)
            "share_target": {"action": "/share", "method": "GET",
                             "params": {"title": "title", "text": "text", "url": "url"}},
        }
        resp = make_response(json.dumps(data))
        resp.headers["Content-Type"] = "application/manifest+json"
        return resp

    @app.route("/share")
    def share():
        parts = [request.args.get(k, "").strip() for k in ("title", "text", "url")]
        text = "\n".join(dict.fromkeys(p for p in parts if p))[:MAX_TEXT]  # de-duplicate, keep order
        # Hand the text to the page in the URL fragment: it stays on the phone and is never logged by a server.
        return redirect("/#share=" + quote(text, safe=""))

    @app.route("/api/session")
    def session():
        out = {"authed": authed(), "langs": list(LANGS)}
        apk = find_apk() if out["authed"] else None
        if apk:
            out["app"] = {"mb": round(os.path.getsize(apk) / 1e6, 1), "address": home_address()}
        if out["authed"]:  # how often ShieldEdge was right in this house (counts only)
            try:
                stats = json.load(open(feedback_path))
                out["feedback"] = {"right": sum(v.get("right", 0) for v in stats.values()),
                                   "total": sum(v.get("right", 0) + v.get("wrong", 0) for v in stats.values())}
            except (OSError, ValueError, AttributeError):
                out["feedback"] = {"right": 0, "total": 0}
        return jsonify(out)

    @app.route("/api/login", methods=["POST"])
    def login():
        ip, now = request.remote_addr or "?", time.time()
        for addr in list(fails):  # forget old failures (keeps memory bounded)
            dq = fails[addr]
            while dq and dq[0] < now - 60:
                dq.popleft()
            if not dq:
                del fails[addr]
        if len(fails.get(ip, ())) >= MAX_FAILS_PER_MIN or sum(map(len, fails.values())) >= MAX_FAILS_PER_MIN_TOTAL:
            return jsonify({"ok": False, "error": "too_many"}), 429
        given = str(_body().get("pin", ""))[:32]
        if not hmac.compare_digest(given.encode("utf-8"), pin.encode("utf-8")):  # bytes: any keyboard's digits
            fails[ip].append(now)
            return jsonify({"ok": False, "error": "wrong_pin"}), 403
        resp = jsonify({"ok": True, "app_key": app_key})
        resp.set_cookie(COOKIE, token, max_age=180 * 24 * 3600, httponly=True, samesite="Strict",
                        secure=request.is_secure)
        return resp

    @app.route("/api/hello")
    def hello():
        """Proves to the app that this is the household's own device, so on another Wi-Fi it never sends a message
        or the PIN to a stranger that happens to have the same address."""
        nonce = request.args.get("nonce", "")
        if not re.fullmatch(r"[0-9a-f]{32}", nonce):
            return jsonify({"error": "bad_nonce"}), 400
        return jsonify({"proof": hmac.new(bytes.fromhex(app_key), nonce.encode(), hashlib.sha256).hexdigest()})

    @app.route("/app/ShieldEdge.apk")
    def app_download():
        if not authed():
            abort(401)
        path = find_apk()
        if path is None:
            abort(404)
        return send_file(path, mimetype="application/vnd.android.package-archive", as_attachment=True,
                         download_name="ShieldEdge.apk")

    @app.route("/app/qr.png")
    def app_qr():
        """A QR code that opens this page on another phone in the house."""
        if not authed():
            abort(401)
        import io
        import qrcode
        buf = io.BytesIO()
        qrcode.make(home_address()).save(buf, format="PNG")
        buf.seek(0)
        return send_file(buf, mimetype="image/png")

    def home_address() -> str:
        """This page's address as other phones reach it (the laptop or Pi itself may be using 127.0.0.1)."""
        host, _, port = request.host.rpartition(":") if re.search(r":\d+$", request.host) else (request.host, "", "")
        if host == "localhost" or _is_loopback(host):
            host = lan_address()
        return f"{request.scheme}://{host}{':' + port if port else ''}"

    @app.route("/api/check", methods=["POST"])
    def check():
        if not authed():
            abort(401)
        data = _body()
        text = str(data.get("text", "")).strip()
        lang = data.get("lang", "en")
        if lang not in LANGS:
            lang = "en"
        if not text:
            return jsonify({"error": "empty"}), 400
        if len(text) > MAX_TEXT:
            return jsonify({"error": "too_long"}), 400
        from shieldedge.upi_qr import analyse_upi, is_upi
        if is_upi(text):
            return jsonify(answer(with_household(analyse_upi(text), text, "SCAM"), lang, "UPI_QR", text))
        if _bare_contact(text):
            # "Is this number a scam?" A number or UPI ID alone cannot be judged by the models.
            hits = household.matches(text)
            if hits:
                det = {"input_type": "SMS", "input": text, "verdict": "SCAM", "confidence": 0.95, "signals": hits}
                return jsonify(answer(det, lang, "SMS", text))
            return jsonify({"verdict": "UNKNOWN", "kind": "CONTACT", "confidence": 0.0, "lang": lang, "info": [],
                            "explanation": "", "steps": [], "caveat": ""})
        kind = "URL" if looks_like_url(text) else "SMS"
        sender = str(data.get("sender", "")).strip()[:40] or None
        det = url_det.predict(text) if kind == "URL" else sms_det.predict(text, sender=sender)
        det = with_household(det, text, "PHISHING" if kind == "URL" else "SCAM")
        return jsonify(answer(det, lang, kind, text))

    def report_text(det: dict, kind: str, text: str) -> str:
        """Details to paste into a 1930 / cybercrime.gov.in / Sanchar Saathi complaint.

        Only the scammer's side (their numbers, links, UPI IDs), never anything about the family."""
        from shieldedge.sms_detector import PHONE_PATTERN, UPI_PATTERN, URL_PATTERN, SAFE_SENDER_NUMBERS
        when = time.strftime("%d %b %Y, %H:%M")
        if kind == "UPI_QR":
            u = det.get("upi", {})
            lines = ["Type: fraudulent UPI QR code (payment request sent as a 'receive money' QR)",
                     f"Payee UPI ID: {u.get('pa', '')}", f"Payee name shown: {u.get('pn', '')}"]
            if u.get("am"):
                lines.append(f"Amount in QR: Rs {u['am']}")
            if u.get("tn"):
                lines.append(f"Note in QR: {u['tn'][:80]}")
        else:
            lines = ["Type: " + ("phishing link" if kind == "URL" else "fraudulent SMS / WhatsApp message")]
            phones = [p for p in dict.fromkeys(PHONE_PATTERN.findall(text)) if not SAFE_SENDER_NUMBERS.search(p)]
            upis = list(dict.fromkeys(m.group(0) for m in UPI_PATTERN.finditer(text)))
            links = list(dict.fromkeys(m.group(0).rstrip(".,)") for m in URL_PATTERN.finditer(text)
                                       if "@" not in m.group(0)))
            if phones:
                lines.append("Scammer phone number(s): " + ", ".join(phones[:3]))
            if upis:
                lines.append("Scammer UPI ID(s): " + ", ".join(upis[:3]))
            if links:
                lines.append("Link(s) in the message: " + ", ".join(links[:3]))
            lines.append("Message text: " + " ".join(text.split())[:300])
        lines.append(f"Received / checked: {when}")
        lines.append("Checked with ShieldEdge (offline scam detector); not clicked, not paid.")
        return "\n".join(lines)

    def answer(det: dict, lang: str, kind: str, text_for_log: str) -> dict:
        if det.get("unread") and det["verdict"] == "SAFE":  # an all-clear would be a guess
            return {"verdict": "UNKNOWN", "kind": "LANGUAGE", "confidence": 0.0, "lang": lang, "info": [],
                    "explanation": "", "steps": [], "caveat": ""}
        ev = engine.evaluate(det)
        out = {"verdict": ev["verdict"], "kind": kind, "confidence": ev["confidence"], "lang": lang, "info": []}
        if ev["requires_advisory"]:
            adv = runner.template_advisory(ev, lang=lang)
            out.update(explanation=adv["explanation"], steps=adv["remediation"], caveat=adv.get("caveat") or ev["caveat"])
            logger.log_alert(ev["input_type"], text_for_log, ev["verdict"], ev["confidence"])
            if ev["verdict"] in ("SCAM", "PHISHING"):
                out["report"] = report_text(det, kind, text_for_log)
                detail = {"URL": ev.get("target", "") or "link", "UPI_QR": "UPI QR"}.get(kind, "SMS")
                events.add("checked_scam", request.remote_addr or "", detail)
        else:
            out.update(explanation="", steps=[], caveat="")
        if kind == "UPI_QR":  # always say whom the QR pays, even when nothing else is wrong
            from shieldedge.i18n import translate_signal
            out["info"] = [translate_signal(det["signals"][0], lang)]
        return out

    @app.route("/api/check-qr", methods=["POST"])
    def check_qr():
        """Decode a QR photo/screenshot on the device and check what it contains. The image is deleted at once."""
        if not authed():
            abort(401)
        lang = request.form.get("lang", "en")
        lang = lang if lang in LANGS else "en"
        f = request.files.get("image")
        if f is None:
            return jsonify({"error": "no_image"}), 400
        from shieldedge.qr_scanner import decode_qr_from_image
        from shieldedge.upi_qr import analyse_upi, is_upi
        fd, path = tempfile.mkstemp(suffix=".img")
        try:
            with os.fdopen(fd, "wb") as out:
                out.write(f.read(MAX_IMAGE + 1)[:MAX_IMAGE + 1])
            if os.path.getsize(path) > MAX_IMAGE:
                return jsonify({"error": "too_big"}), 400
            try:
                from PIL import Image
                with Image.open(path) as im:  # reads the header only
                    if im.size[0] * im.size[1] > MAX_PIXELS:
                        return jsonify({"error": "too_big"}), 400
            except Exception:  # not an image Pillow understands: let the QR decoder decide
                pass
            try:
                codes = decode_qr_from_image(path)
            except (ValueError, ImportError):
                codes = []
        finally:
            os.remove(path)
        if not codes:
            return jsonify({"error": "no_qr"}), 422
        data = codes[0]["data"][:MAX_TEXT]
        if is_upi(data):
            return jsonify(answer(with_household(analyse_upi(data), data, "SCAM"), lang, "UPI_QR", data))
        if looks_like_url(data):
            return jsonify(answer(with_household(url_det.predict(data), data, "PHISHING"), lang, "URL", data))
        return jsonify(answer(with_household(sms_det.predict(data), data, "SCAM"), lang, "SMS", data))

    llm_lock = threading.Lock()

    @app.route("/api/explain", methods=["POST"])
    def explain():
        """Optional longer English explanation by Llama 3.2 1B on this device (validated; template fallback)."""
        if not authed():
            abort(401)
        text = str(_body().get("text", "")).strip()[:MAX_TEXT]
        if not text:
            return jsonify({"error": "empty"}), 400
        from shieldedge.prompt_constructor import construct_prompt
        from shieldedge.upi_qr import analyse_upi, is_upi
        if is_upi(text):
            det = analyse_upi(text)
        else:
            det = url_det.predict(text) if looks_like_url(text) else sms_det.predict(text)
        ev = engine.evaluate(det)
        if not ev["requires_advisory"]:
            return jsonify({"error": "not_flagged"}), 400
        if not llm_lock.acquire(blocking=False):
            return jsonify({"error": "busy"}), 429
        try:
            t0 = time.perf_counter()
            res = runner.generate_advisory(ev, construct_prompt(ev))
        finally:
            llm_lock.release()
        return jsonify({"explanation": res["explanation"], "source": res["source"],
                        "llm": res["source"].startswith("Llama"), "seconds": round(time.perf_counter() - t0, 1)})

    @app.route("/api/feedback", methods=["POST"])
    def feedback():
        """'Was this answer right?' Counts only, plus an opt-in anonymised copy for the consent-based dataset."""
        if not authed():
            abort(401)
        d = _body()
        verdict = str(d.get("verdict", ""))
        right = bool(d.get("right"))
        if verdict not in ("SAFE", "SUSPICIOUS", "SCAM", "PHISHING"):
            return jsonify({"error": "bad_verdict"}), 400
        stats = _bump_feedback(feedback_path, verdict, right)
        saved, learned = False, 0
        text = str(d.get("text", "")).strip()[:MAX_TEXT]
        confirmed_scam = (verdict != "SAFE") == right
        if text and confirmed_scam:
            learned = household.remember(text)  # salted hashes of the scammer's numbers / UPI IDs / domains
        elif text:
            household.forget(text)  # a genuine message: undo an earlier mistaken report
        if d.get("save") and text and not text.lower().startswith("upi://"):
            saved = _save_anonymised(collect_dir, text, verdict, right)
        return jsonify({"ok": True, "saved": saved, "learned": learned, "stats": stats})

    @app.route("/api/summary")
    def summary():
        """Home safety screen: is the home protected, what was stopped this week, the timeline."""
        if not authed():
            abort(401)
        out = events.summary()
        out["protected"] = {"shield": bool(home is not None and home.status.get("shield")),
                            "watch": bool(home is not None and home.status.get("running"))}
        out["you"] = request.remote_addr or ""
        return jsonify(out)

    @app.route("/api/devices", methods=["POST"])
    def devices():
        """Give a device a family name, e.g. 'Papa's phone'."""
        if not authed():
            abort(401)
        d = _body()
        device = str(d.get("device") or request.remote_addr or "")
        events.name(device, str(d.get("name", "")))
        return jsonify({"ok": True, "names": events.names})

    @app.route("/api/unblock", methods=["POST"])
    def unblock():
        """The family says a blocked website is genuine: stop blocking it, from now on."""
        if not authed():
            abort(401)
        site = str(_body().get("site", ""))[:253]
        if home is None or not home.allow(site):
            return jsonify({"error": "not_blocked"}), 404
        events.save_allowed(home.allowed)
        return jsonify({"ok": True})

    @app.route("/api/event", methods=["POST"])
    def app_event():
        """The companion app reports a warning it showed on the phone (type only, no message text)."""
        if not authed():
            abort(401)
        d = _body()
        events.add("app_warning", request.remote_addr or "", str(d.get("detail", "SMS"))[:30])
        return jsonify({"ok": True})

    @app.route("/api/home")
    def home_alerts():
        """Home Wi-Fi alerts for the family page, explained in the requested language."""
        if not authed():
            abort(401)
        lang = request.args.get("lang", "en")
        lang = lang if lang in LANGS else "en"
        try:
            since = int(request.args.get("since", 0))
        except ValueError:
            since = 0
        if home is None:
            return jsonify({"enabled": False, "alerts": []})
        out = []
        for a in home.recent(since):
            if a["ts"] < time.time() - 86400:  # older ones stay in the timeline
                continue
            ev = engine.evaluate(a["det"])
            adv = runner.template_advisory(ev, lang=lang)
            out.append({"id": a["id"], "time": time.strftime("%H:%M", time.localtime(a["ts"])), "kind": a["kind"],
                        "summary": a["det"]["flow_summary"], "explanation": adv["explanation"],
                        "steps": adv["remediation"], "site": a["det"].get("target", "")
                        if a["kind"] in ("blocked", "dns") else ""})
        return jsonify({"enabled": True, "watching": home.status["running"], "baseline": home.status["baseline"],
                        "alerts": out[-10:]})

    @app.errorhandler(401)
    def unauthorized(e):
        return jsonify({"error": "pin_required"}), 401

    @app.errorhandler(413)
    def too_large(e):
        return jsonify({"error": "too_big"}), 413

    return app


BLOCK_PAGE = """<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,
initial-scale=1"><title>Blocked by ShieldEdge</title><style>body{font:20px/1.5 system-ui,sans-serif;background:#0b1016;
color:#e6edf3;margin:0;padding:24px}h1{color:#ff8a8a;font-size:26px}.box{border:2px solid #ef5b5b;border-radius:12px;
padding:18px;max-width:560px;margin:auto}</style></head><body><div class="box"><h1>&#9888; Blocked by ShieldEdge</h1>
<p><b>{host}</b> looks like a scam website, so ShieldEdge stopped it before it opened.</p>
<p>यह वेबसाइट धोखाधड़ी लगती है, इसलिए ShieldEdge ने इसे खुलने से पहले रोक दिया। कोई जानकारी न डालें।</p>
<p>Do not enter any details. If you already did, call your bank and 1930.</p></div></body></html>"""


def start_block_page(port: int = 80):
    """Explain blocks in the browser for plain-http scam links (needs permission for port 80; optional)."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import html

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            host = html.escape((self.headers.get("Host") or "this site").split(":")[0][:100])
            body = BLOCK_PAGE.replace("{host}", host).encode("utf-8")
            self.send_response(403)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    try:
        server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    except OSError:
        return None
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def start_shield(home, logger, url_det, port: int = 53, upstream: str = None):
    """Run the scam shield (DNS) and send every block to the family page alerts."""
    from shieldedge.dns_shield import DnsShield, default_upstream

    page = start_block_page(80)
    block_ip = lan_address() if page else "0.0.0.0"

    def on_block(det):
        if home is None or home.on_alert(det):
            logger.log_alert("URL", det["input"], det["verdict"], det["confidence"])

    shield = DnsShield(url_det, upstream=upstream or default_upstream(), block_ip=block_ip, on_block=on_block)
    try:
        try:
            server = shield.serve("0.0.0.0", port)
        except OSError:  # Ubuntu's own resolver already uses this port on 127.0.0.53: take the home address only
            server = shield.serve(lan_address(), port)
    except OSError as exc:
        print(f"[family] scam shield could not use port {port} ({exc}); run it from the service "
              f"(scripts/install_home_service.sh) or pass --shield-port")
        return None
    threading.Thread(target=server.serve_forever, daemon=True).start()
    if home is not None:
        home.shield, shield.allow = shield, home.allowed
        home.status["shield"] = True
    print(f"[family] scam shield answering DNS on port {port} (upstream {shield.upstream[0]}, blocked names -> "
          f"{block_ip}{', block page on port 80' if page else ''}). Set this device as the DNS server in the router.")
    return shield


def run(host: str = "0.0.0.0", port: int = 8090, pin: str = None, tls=None, live: str = None, baseline: bool = True,
        beacons: bool = False, shield_port: int = None):
    from shieldedge.decision_engine import DecisionEngine
    from shieldedge.llama_runner import LlamaAdvisoryRunner
    from shieldedge.sms_detector import SMSDetector
    from shieldedge.storage import AlertLogger
    from shieldedge.url_detector import URLDetector

    models = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "models")
    chosen = pin or os.environ.get("SHIELDEDGE_PIN")
    if chosen and (len(chosen) < 4 or not chosen.isdigit()):
        raise SystemExit("The household PIN must be at least 4 digits (6 recommended).")
    if chosen and (len(set(chosen)) == 1 or chosen in "0123456789" or chosen in "9876543210"):
        print("[family] WARNING: this PIN is easy to guess (repeated or sequential digits); choose another.")
    generated = not chosen
    pin = pin or os.environ.get("SHIELDEDGE_PIN") or f"{secrets.randbelow(10 ** 6):06d}"
    pin_note = f"household PIN: {pin}" if generated or not os.environ.get("SHIELDEDGE_PIN") else "household PIN from SHIELDEDGE_PIN"
    logger = AlertLogger()
    home = HomeAlerts() if (live or shield_port) else None
    if live:
        print(f"[family] watching the home network from {live}; alerts appear on the family page")
        start_home_guard(live, home, logger, baseline, beacons)
    if shield_port:
        start_shield(home, logger, URLDetector(os.path.join(models, "url_model.joblib")), port=shield_port)
    app = create_family_app(URLDetector(os.path.join(models, "url_model.joblib")),
                            SMSDetector(os.path.join(models, "sms_pipeline.joblib")), DecisionEngine(),
                            LlamaAdvisoryRunner(), logger, pin, home, secret_path=SECRET_PATH)
    scheme = "https" if tls else "http"
    print(f"[family] ShieldEdge family check on {scheme}://<this device's address>:{port}  ({pin_note})")
    print("[family] Open it on a phone connected to the same Wi-Fi. Nothing is sent to the internet.")
    if not tls:
        print("[family] Plain HTTP: paste messages into the box. For Android 'Share -> ShieldEdge', run with "
              "--tls CERT KEY and trust the certificate on the phone (see docs/FAMILY_CHECK.md).")
    app.run(host=host, port=port, debug=False, threaded=True, use_reloader=False,
            ssl_context=tuple(tls) if tls else None)
