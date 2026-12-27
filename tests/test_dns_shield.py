"""Scam shield: the home's DNS answers scam domains with a block address, everything else is forwarded."""

import socket
import threading

import dpkt
import pytest

from shieldedge.dns_shield import DnsShield
from shieldedge.url_detector import URLDetector

URL = URLDetector("models/url_model.joblib")
REAL_IP = "93.184.216.34"


def _query(name, qtype=dpkt.dns.DNS_A, qid=7):
    return bytes(dpkt.dns.DNS(id=qid, qr=dpkt.dns.DNS_Q, rd=1, qd=[dpkt.dns.DNS.Q(name=name, type=qtype, cls=dpkt.dns.DNS_IN)]))


@pytest.fixture()
def upstream():
    """A fake resolver that answers every A query with REAL_IP."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    stop = threading.Event()

    def run():
        s.settimeout(0.2)
        while not stop.is_set():
            try:
                data, addr = s.recvfrom(4096)
            except OSError:
                continue
            q = dpkt.dns.DNS(data)
            r = dpkt.dns.DNS(id=q.id, qr=dpkt.dns.DNS_R, rd=1, ra=1, qd=q.qd, an=[dpkt.dns.DNS.RR(
                name=q.qd[0].name, type=dpkt.dns.DNS_A, cls=dpkt.dns.DNS_IN, ttl=300, rdata=socket.inet_aton(REAL_IP))])
            s.sendto(bytes(r), addr)

    t = threading.Thread(target=run, daemon=True)
    t.start()
    yield s.getsockname()[1]
    stop.set()
    s.close()


def _ask(port, name, qtype=dpkt.dns.DNS_A):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
        c.settimeout(10)
        c.sendto(_query(name, qtype), ("127.0.0.1", port))
        return dpkt.dns.DNS(c.recvfrom(4096)[0])


def test_shield_blocks_scams_and_forwards_the_rest(upstream):
    alerts = []
    shield = DnsShield(URL, upstream="127.0.0.1", upstream_port=upstream, block_ip="192.168.1.50", on_block=alerts.append)
    server = shield.serve("127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    try:
        ok = _ask(port, "www.google.com")
        assert socket.inet_ntoa(ok.an[0].rdata) == REAL_IP                      # forwarded unchanged
        bad = _ask(port, "sbi-kyc-help.xyz")
        assert socket.inet_ntoa(bad.an[0].rdata) == "192.168.1.50"              # answered with the block address
        assert _ask(port, "sbi-kyc-help.xyz", dpkt.dns.DNS_AAAA).an == []         # no IPv6 way around it
        for name in ("api.twitter.com", "play.googleapis.com", "r3---sn-ab5l6nrz.googlevideo.com", "printer.local"):
            assert socket.inet_ntoa(_ask(port, name).an[0].rdata) == REAL_IP    # CDN/API names are not blocked
        assert [a["target"] for a in alerts] == ["sbi-kyc-help.xyz", "sbi-kyc-help.xyz"]
        assert alerts[0]["kind"] == "blocked" and alerts[0]["src"] == "127.0.0.1"
        assert shield.stats["blocked"] == 2 and shield.stats["forwarded"] >= 5
    finally:
        server.shutdown()


def test_unblock_and_upstream_failure():
    shield = DnsShield(URL, upstream="127.0.0.1", upstream_port=9, block_ip="0.0.0.0")  # nothing listens on port 9
    shield.unblock("sbi-kyc-help.xyz")
    assert shield.check("sbi-kyc-help.xyz")[0] is False
    reply = dpkt.dns.DNS(shield.handle(_query("www.google.com"), "10.0.0.5"))
    assert reply.rcode == dpkt.dns.DNS_RCODE_SERVFAIL and shield.stats["upstream_errors"] == 1
    assert shield.handle(b"garbage", "10.0.0.5") == b""


def test_blocks_reach_the_family_page(upstream, tmp_path):
    from shieldedge.decision_engine import DecisionEngine
    from shieldedge.family import HomeAlerts, create_family_app, start_shield
    from shieldedge.llama_runner import LlamaAdvisoryRunner
    from shieldedge.sms_detector import SMSDetector
    from shieldedge.storage import AlertLogger
    home, logger = HomeAlerts(), AlertLogger(str(tmp_path / "a.db"))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    shield = start_shield(home, logger, URL, port=port, upstream="127.0.0.1")
    shield.upstream = ("127.0.0.1", upstream)
    _ask(port, "paytm-kyc-pending.shop")
    app = create_family_app(URL, SMSDetector("models/sms_pipeline.joblib"), DecisionEngine(), LlamaAdvisoryRunner(),
                            logger, "482193", home)
    d = app.test_client().get("/api/home?lang=hi").get_json()
    assert d["alerts"][0]["kind"] == "blocked"
    assert "ShieldEdge ने paytm-kyc-pending.shop को रोक दिया" in d["alerts"][0]["explanation"]


def test_service_unit_allows_dns_port():
    import os
    import subprocess
    out = subprocess.run(["bash", "scripts/install_home_service.sh"], capture_output=True, text=True, timeout=30,
                         env={**os.environ, "DRY_RUN": "1", "IFACE": "wlan0", "EXTRA_ARGS": "--shield"})
    assert "CAP_NET_BIND_SERVICE" in out.stdout and "--family --live wlan0 --port 8090 --shield" in out.stdout


def _family(tmp_path, home):
    from shieldedge.decision_engine import DecisionEngine
    from shieldedge.family import create_family_app
    from shieldedge.llama_runner import LlamaAdvisoryRunner
    from shieldedge.sms_detector import SMSDetector
    from shieldedge.storage import AlertLogger
    return create_family_app(URL, SMSDetector("models/sms_pipeline.joblib"), DecisionEngine(), LlamaAdvisoryRunner(),
                             AlertLogger(str(tmp_path / "a.db")), "482193", home, events_dir=str(tmp_path / "ev"))


def test_one_tap_is_one_alert_and_family_can_unblock(tmp_path):
    from shieldedge.dns_watch import DnsWatch
    from shieldedge.family import HomeAlerts
    home = HomeAlerts()
    home.shield = shield = DnsShield(URL, upstream="127.0.0.1", upstream_port=9, on_block=home.on_alert)
    shield.allow = home.allowed
    c = _family(tmp_path, home).test_client()
    for det in DnsWatch(URL).check("192.168.1.9", "www.sbi-kyc-help.xyz"):   # the Wi-Fi watch sees it first
        assert home.on_alert(det)
    for qtype in (dpkt.dns.DNS_A, dpkt.dns.DNS_AAAA, 65, dpkt.dns.DNS_A):
        shield.handle(_query("www.sbi-kyc-help.xyz", qtype), "192.168.1.9")
    alerts = c.get("/api/home").get_json()["alerts"]
    assert [(a["kind"], a["site"]) for a in alerts] == [("blocked", "www.sbi-kyc-help.xyz")]
    assert c.get("/api/summary").get_json()["week"] == {"blocked": 1, "warned": 0, "home_alerts": 0}

    assert c.post("/api/unblock", json={"site": "sbi-kyc-help.xyz"}, environ_base={"REMOTE_ADDR": "192.168.1.9"}).status_code == 401
    for bad in ("never-blocked.top", "xyz", "", ["x"]):
        assert c.post("/api/unblock", json={"site": bad}).status_code == 404
    assert shield.check("www.sbi-kyc-help.xyz")[0] is True
    assert c.post("/api/unblock", json={"site": "www.sbi-kyc-help.xyz"}).status_code == 200
    assert shield.check("www.sbi-kyc-help.xyz")[0] is False and shield.check("m.sbi-kyc-help.xyz")[0] is False
    assert shield.check("other-sbi-kyc-help.xyz")[0] is True
    assert c.get("/api/home").get_json()["alerts"] == []
    after_restart = HomeAlerts()
    _family(tmp_path, after_restart)
    assert after_restart.allowed == {"sbi-kyc-help.xyz"}


def test_long_answers_over_tcp_and_home_only():
    import struct
    big = b"\x00\x07" + b"x" * 5000
    up = socket.create_server(("127.0.0.1", 0))

    def answer():
        s, _ = up.accept()
        s.recv(4096)
        s.sendall(struct.pack("!H", len(big)) + big)
        s.close()
    threading.Thread(target=answer, daemon=True).start()
    shield = DnsShield(URL, upstream="127.0.0.1", upstream_port=up.getsockname()[1])
    server = shield.serve("127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with socket.create_connection(server.server_address, timeout=10) as s:
            q = _query("www.google.com")
            s.sendall(struct.pack("!H", len(q)) + q)
            got = b""
            while len(got) < len(big) + 2:
                got += s.recv(65536)
        assert got[2:] == big
    finally:
        server.shutdown()
        up.close()
    assert shield.handle(_query("www.google.com"), "8.8.8.8") == b""            # not a resolver for the internet


def test_reply_to_another_question_is_dropped():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))

    def answer():
        data, addr = s.recvfrom(4096)
        s.sendto(b"\xff\xff" + data[2:], addr)
    threading.Thread(target=answer, daemon=True).start()
    shield = DnsShield(URL, upstream="127.0.0.1", upstream_port=s.getsockname()[1])
    assert dpkt.dns.DNS(shield.handle(_query("www.google.com"), "10.0.0.5")).rcode == dpkt.dns.DNS_RCODE_SERVFAIL


def test_upstream_is_never_this_device(tmp_path, monkeypatch):
    from shieldedge.dns_shield import default_upstream
    monkeypatch.delenv("SHIELDEDGE_UPSTREAM", raising=False)
    resolv, routes = tmp_path / "resolv.conf", tmp_path / "route"
    resolv.write_text("nameserver 127.0.0.53\nnameserver fe80::1\nnameserver 192.168.0.50\n")
    routes.write_text("Iface Destination Gateway Flags\nwlan0 00000000 0100A8C0 0003\n")
    assert default_upstream(str(resolv), str(routes), own="192.168.0.50") == "192.168.0.1"  # the router
    assert default_upstream(str(resolv), str(routes), own="192.168.0.7") == "192.168.0.50"


def test_shield_starts_next_to_another_resolver(upstream, tmp_path, monkeypatch):
    """Ubuntu's systemd-resolved holds the DNS port on 127.0.0.53, so all addresses at once cannot be taken."""
    import shieldedge.family as fam
    from shieldedge.storage import AlertLogger
    monkeypatch.setattr(fam, "lan_address", lambda: "127.0.0.1")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
        other.bind(("127.0.0.53", 0))
        port = other.getsockname()[1]
        home = fam.HomeAlerts()
        shield = fam.start_shield(home, AlertLogger(str(tmp_path / "a.db")), URL, port=port, upstream="127.0.0.1")
        shield.upstream = ("127.0.0.1", upstream)
        assert home.status["shield"] and socket.inet_ntoa(_ask(port, "www.google.com").an[0].rdata) == REAL_IP
        # and when nothing can be taken, the family page must not say the shield is on
        home2 = fam.HomeAlerts()
        assert fam.start_shield(home2, AlertLogger(str(tmp_path / "a.db")), URL, port=port, upstream="127.0.0.1") is None
        assert not home2.status.get("shield")
