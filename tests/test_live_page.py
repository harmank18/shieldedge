"""ShieldEdge Live (live/): the messages on the page get the answers its story needs, and it works offline."""
import os
import re
import shutil
import subprocess
import sys

import pytest

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIVE = os.path.join(BASE, "live")
sys.path[:0] = [BASE, os.path.join(BASE, "models")]


def read(name):
    return open(os.path.join(LIVE, name), encoding="utf-8").read()


@pytest.mark.skipif(not shutil.which("node"), reason="Node.js is not installed")
def test_every_message_on_the_page_gets_the_right_answer(tmp_path):
    import export_sms_mobile
    export_sms_mobile.export(str(tmp_path))
    r = subprocess.run(["node", os.path.join(LIVE, "content.mjs"), str(tmp_path)], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_offline_copy_has_every_file_the_page_needs():
    sw = read("sw.js")
    for name in ["app.js", "detector.js", "house.js", "text.js", "style.css", "icon.svg", "model/meta.json",
                 "model/vocab.json", "model/rules.json", "model/coef.f32"]:
        assert f'"{name}"' in sw, name
    fonts = {f for f in os.listdir(os.path.join(LIVE, "fonts")) if f.endswith(".woff2")}
    assert fonts == set(re.findall(r"fonts/([\w-]+\.woff2)", read("style.css")))
    listed = {f"{f}-{s}-700.woff2" for f in ("baloo-2", "mukta") for s in ("latin", "devanagari")}
    assert fonts == listed | set(re.findall(r'"fonts/([\w-]+\.woff2)"', sw))


def test_the_page_cannot_send_messages_anywhere():
    html, app = read("index.html"), read("app.js")
    assert "default-src 'self'" in html and "form-action 'none'" in html
    assert app.count("innerHTML") == 1  # the drawing of the house; messages are always added as text
    assert set(re.findall(r"https?://[\w./]+", app)) == {"https://wa.me/"}
