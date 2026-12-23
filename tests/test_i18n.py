"""Hindi / Hinglish advisories: vetted templates only, every detector signal translated."""

import re

import pytest

from shieldedge import i18n
from shieldedge.decision_engine import DecisionEngine
from shieldedge.llama_runner import LlamaAdvisoryRunner
from shieldedge.network_detector import NetworkDetector
from shieldedge.sms_detector import SMSDetector
from shieldedge.url_detector import URLDetector

DEVANAGARI = re.compile(r"[\u0900-\u097F]")

URLS = ["http://sbi-net-banking-update.xyz/login", "http://sbi-rewards.in/SBIRewards.apk", "https://secure-update-account.weebly.com/", "https://bit.ly/3xYz12",
        "http://103.211.42.17/sbi/login.html", "https://amaz0n-offers.shop/", "https://www.onlinesbi.sbi/"]
SMS = ["Aapka SBI khata band ho jayega. Turant KYC update karo: http://sbi-kyc-help.xyz",
       "Your electricity will be disconnected tonight at 9.30 pm. Call electricity officer 9823012938 immediately",
       "Congratulations! You won Rs 25,00,000 in KBC Lucky Draw. Contact on WhatsApp 7019283746 to claim.",
       "Rs 4,999 credited to your account by mistake. Please return it to 9182736450@ybl immediately.",
       "आपका खाता बंद हो जाएगा, तुरंत KYC करें http://kyc-help.top",
       "Shaadi ka card bheja hai, zaroor aana! Wedding_Invitation_Card.apk",
       "This is HDFC customer care. To process your refund please install AnyDesk and share the 9 digit code."]
FLOWS = [{"dst_port": 4444, "byte_rate": 2_000_000, "packet_rate": 600},
         {"dst_port": 9878, "duration": 0.00005, "total_fwd_packets": 1, "total_bwd_packets": 1, "is_tcp": 1,
          "syn_flag_count": 1, "rst_flag_count": 1, "packet_rate": 40000, "byte_rate": 0}]


@pytest.fixture(scope="module")
def evidence():
    engine = DecisionEngine()
    u, s, n = URLDetector("models/url_model.joblib"), SMSDetector("models/sms_pipeline.joblib"), \
        NetworkDetector("models/network_model.joblib")
    dets = [u.predict(x) for x in URLS] + [s.predict(x) for x in SMS] + [n.predict_flow(f) for f in FLOWS]
    return [engine.evaluate(d) for d in dets]


@pytest.mark.parametrize("lang", ["hi", "hinglish"])
def test_every_real_signal_is_translated(evidence, lang):
    signals = {sig for ev in evidence for sig in ev["signals"]}
    assert len(signals) >= 15
    untranslated = [sig for sig in signals if i18n.translate_signal(sig, lang) == sig]
    assert not untranslated


def test_translation_keeps_hosts_and_numbers():
    sig = "Uses the name 'SBI' but sbi-login.xyz is not an official SBI website"
    assert i18n.translate_signal(sig, "hi") == "'SBI' का नाम इस्तेमाल करता है, लेकिन sbi-login.xyz SBI की आधिकारिक वेबसाइट नहीं है"
    assert "XXXXXX2938" in i18n.translate_signal("Asks you to contact a private mobile number (XXXXXX2938)", "hinglish")


def test_unknown_signal_stays_english():
    assert i18n.translate_signal("Some brand new detector signal", "hi") == "Some brand new detector signal"


@pytest.mark.parametrize("lang", ["hi", "hinglish"])
def test_localized_advisory_never_uses_llama(evidence, lang, monkeypatch):
    runner = LlamaAdvisoryRunner()
    monkeypatch.setattr(runner, "run_llm", lambda *a, **k: pytest.fail("Llama must not run for Hindi/Hinglish"))
    runner.has_executorch = True
    for ev in evidence:
        if not ev["requires_advisory"]:
            continue
        adv = runner.generate_advisory(ev, prompt="unused", lang=lang)
        assert adv["source"].startswith("ShieldEdge vetted")
        from shieldedge.advisory_playbook import needs_app_step
        assert len(adv["remediation"]) == 3 + (ev["verdict"] == "SUSPICIOUS") + needs_app_step(ev["signals"])
        # the steps are pure template text; the explanation may quote Hindi words the detector found
        assert bool(DEVANAGARI.search("".join(adv["remediation"]))) == (lang == "hi")
        if lang == "hi":
            assert DEVANAGARI.search(adv["explanation"])
        assert "1930" in adv["advisory"] or ev["input_type"] == "NETWORK_FLOW"


def test_suspicious_gets_extra_step_and_caveat():
    ev = {"verdict": "SUSPICIOUS", "input_type": "URL", "confidence": 0.6, "signals": []}
    adv = LlamaAdvisoryRunner.localized_advisory(ev, "hi")
    assert adv["remediation"][0] == i18n.REMEDIATION_I18N["hi"]["suspicious"]
    assert "पक्का यक़ीन नहीं" in adv["caveat"]
    assert adv["explanation"].startswith("यह लिंक संदिग्ध लगता है")


def test_bad_language_rejected():
    with pytest.raises(ValueError):
        LlamaAdvisoryRunner().template_advisory({"verdict": "SCAM", "input_type": "SMS"}, lang="fr")


def test_rest_api_lang(tmp_path, monkeypatch):
    import shieldedge.api_server as api
    from shieldedge.storage import AlertLogger
    monkeypatch.setattr(api, "_logger", AlertLogger(str(tmp_path / "alerts.db")))  # never touch the real audit log
    c = api.app.test_client()
    r = c.post("/analyze/sms", json={"message": "Aapka SBI khata band ho jayega. Turant KYC update karo: http://sbi-kyc-help.xyz",
                                     "explain": True, "lang": "hi"})
    assert r.status_code == 200 and "[क्या करें]" in r.get_json()["advisory"]
    assert c.post("/analyze/sms", json={"message": "hi", "lang": "fr"}).status_code == 400
