"""DNS watch: phishing domains looked up at home, without crying wolf on CDN/API hostnames."""

import io
import os
import socket

import dpkt
import pandas as pd

from shieldedge.dns_watch import DnsWatch
from shieldedge.live import LiveGuardian
from shieldedge.network_detector import NetworkDetector
from shieldedge.url_detector import URLDetector, dns_alert_worthy
from test_flow_meter import _write

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
URL = URLDetector(os.path.join(BASE, "models", "url_model.joblib"))
T0 = 1_700_000_000.0


def test_domain_lists():
    d = pd.read_csv(os.path.join(BASE, "data", "curated", "dns_names_test.csv"))
    alert = [dns_alert_worthy(URL.predict(f"https://{n}/")) for n in d.name]
    d["alert"] = alert
    assert d[d.label == "phishing"].alert.all()                       # 32/32
    assert d[d.label == "benign"].alert.sum() == 0                     # 0/126 (cred.club now official)


def _dns_query(src, name, sport):
    q = dpkt.dns.DNS(id=sport, qr=dpkt.dns.DNS_Q, opcode=dpkt.dns.DNS_QUERY, rd=1,
                     qd=[dpkt.dns.DNS.Q(name=name, type=dpkt.dns.DNS_A, cls=dpkt.dns.DNS_IN)])
    udp = dpkt.udp.UDP(sport=sport, dport=53, data=bytes(q))
    udp.ulen = len(udp)
    ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton("192.168.1.1"), p=dpkt.ip.IP_PROTO_UDP, data=udp)
    ip.len = len(ip)
    return bytes(dpkt.ethernet.Ethernet(src=b"\x00" * 6, dst=b"\x01" * 6, type=dpkt.ethernet.ETH_TYPE_IP, data=ip))


def test_live_dns_alert(tmp_path):
    names = ["www.google.com", "r3---sn-ab5l6nrz.googlevideo.com", "sbi-kyc-help.xyz", "sbi-kyc-help.xyz",
             "printer.local", "api.twitter.com", "paytm-kyc-pending.shop"]
    _write(str(tmp_path / "dns.pcap"), [(T0 + i, _dns_query("192.168.1.23", n, 40000 + i)) for i, n in enumerate(names)])
    alerts = []
    stats = LiveGuardian(NetworkDetector(os.path.join(BASE, "models", "network_model.joblib")), on_alert=alerts.append,
                         dns=DnsWatch(URL)).run(io.BytesIO((tmp_path / "dns.pcap").read_bytes()))
    assert stats["dns_queries"] == 7
    assert [a["target"] for a in alerts] == ["sbi-kyc-help.xyz", "paytm-kyc-pending.shop"]   # each once
    assert alerts[0]["kind"] == "dns" and alerts[0]["input_type"] == "URL" and alerts[0]["src"] == "192.168.1.23"
    assert alerts[0]["signals"][0] == "A device on your network (192.168.1.23) looked up sbi-kyc-help.xyz"


def test_dns_alert_on_family_page_in_hindi():
    from shieldedge.decision_engine import DecisionEngine
    from shieldedge.family import HomeAlerts, create_family_app
    from shieldedge.llama_runner import LlamaAdvisoryRunner
    from shieldedge.sms_detector import SMSDetector
    from shieldedge.storage import AlertLogger
    import tempfile
    home = HomeAlerts()
    for a in DnsWatch(URL).check("192.168.1.23", "sbi-kyc-help.xyz", T0):
        home.on_alert(a)
    app = create_family_app(URL, SMSDetector(os.path.join(BASE, "models", "sms_pipeline.joblib")), DecisionEngine(),
                            LlamaAdvisoryRunner(), AlertLogger(os.path.join(tempfile.mkdtemp(), "a.db")), "4821", home)
    d = app.test_client().get("/api/home?lang=hi").get_json()
    assert d["alerts"][0]["kind"] == "dns"
    assert "ने sbi-kyc-help.xyz खोला" in d["alerts"][0]["explanation"]
    assert "इस लिंक को न खोलें" in d["alerts"][0]["steps"][0]
