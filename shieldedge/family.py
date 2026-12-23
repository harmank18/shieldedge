"""
Family phone check: a page the Pi serves on the home Wi-Fi so anyone in the family can check a
suspicious SMS, WhatsApp forward or link from their own phone.

  python shieldedge.py --family            # http://<pi-address>:8090 on the home network, PIN printed at start
  python shieldedge.py --family --pin 4821 # choose the household PIN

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
import json
import os
import secrets
import time
from collections import defaultdict, deque
from urllib.parse import quote

from flask import Flask, abort, jsonify, make_response, redirect, request, send_from_directory

from shieldedge.i18n import LANGS

WEB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "family_web")
MAX_TEXT = 2000
COOKIE = "se_family"
MAX_FAILS_PER_MIN = 5


def looks_like_url(text: str) -> bool:
    return " " not in text and "\n" not in text and "." in text and len(text) <= 2048


def _is_loopback(addr: str) -> bool:
    try:
        return ipaddress.ip_address(addr).is_loopback
    except ValueError:
        return False


def create_family_app(url_det, sms_det, engine, runner, logger, pin: str) -> Flask:
    app = Flask(__name__, static_folder=None)
    secret = secrets.token_bytes(32)
    token = hmac.new(secret, pin.encode(), hashlib.sha256).hexdigest()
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
                                                   "style-src 'self'; script-src 'self'; connect-src 'self'")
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
        return jsonify({"authed": authed(), "langs": list(LANGS)})

    @app.route("/api/login", methods=["POST"])
    def login():
        ip, now = request.remote_addr or "?", time.time()
        q = fails[ip]
        while q and q[0] < now - 60:
            q.popleft()
        if len(q) >= MAX_FAILS_PER_MIN:
            return jsonify({"ok": False, "error": "too_many"}), 429
        given = str((request.get_json(silent=True) or {}).get("pin", ""))
        if not hmac.compare_digest(given, pin):
            q.append(now)
            return jsonify({"ok": False, "error": "wrong_pin"}), 403
        resp = jsonify({"ok": True})
        resp.set_cookie(COOKIE, token, max_age=180 * 24 * 3600, httponly=True, samesite="Strict")
        return resp

    @app.route("/api/check", methods=["POST"])
    def check():
        if not authed():
            abort(401)
        data = request.get_json(silent=True) or {}
        text = str(data.get("text", "")).strip()
        lang = data.get("lang", "en")
        if lang not in LANGS:
            lang = "en"
        if not text:
            return jsonify({"error": "empty"}), 400
        if len(text) > MAX_TEXT:
            return jsonify({"error": "too_long"}), 400
        kind = "URL" if looks_like_url(text) else "SMS"
        det = url_det.predict(text) if kind == "URL" else sms_det.predict(text)
        ev = engine.evaluate(det)
        out = {"verdict": ev["verdict"], "kind": kind, "confidence": ev["confidence"], "lang": lang}
        if ev["requires_advisory"]:
            adv = runner.template_advisory(ev, lang=lang)
            out.update(explanation=adv["explanation"], steps=adv["remediation"], caveat=adv.get("caveat") or ev["caveat"])
            logger.log_alert(ev["input_type"], text, ev["verdict"], ev["confidence"])
        else:
            out.update(explanation="", steps=[], caveat="")
        return jsonify(out)

    @app.errorhandler(401)
    def unauthorized(e):
        return jsonify({"error": "pin_required"}), 401

    return app


def run(host: str = "0.0.0.0", port: int = 8090, pin: str = None, tls=None):
    from shieldedge.decision_engine import DecisionEngine
    from shieldedge.llama_runner import LlamaAdvisoryRunner
    from shieldedge.sms_detector import SMSDetector
    from shieldedge.storage import AlertLogger
    from shieldedge.url_detector import URLDetector

    models = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "models")
    pin = pin or os.environ.get("SHIELDEDGE_PIN") or f"{secrets.randbelow(10 ** 6):06d}"
    app = create_family_app(URLDetector(os.path.join(models, "url_model.joblib")),
                            SMSDetector(os.path.join(models, "sms_pipeline.joblib")), DecisionEngine(),
                            LlamaAdvisoryRunner(), AlertLogger(), pin)
    scheme = "https" if tls else "http"
    print(f"[family] ShieldEdge family check on {scheme}://<this device's address>:{port}  (household PIN: {pin})")
    print("[family] Open it on a phone connected to the same Wi-Fi. Nothing is sent to the internet.")
    if not tls:
        print("[family] Plain HTTP: paste messages into the box. For Android 'Share -> ShieldEdge', run with "
              "--tls CERT KEY and trust the certificate on the phone (see docs/FAMILY_CHECK.md).")
    app.run(host=host, port=port, debug=False, threaded=True, use_reloader=False,
            ssl_context=tuple(tls) if tls else None)
