"""
Can Llama 3.2 1B-Instruct (INT4, ExecuTorch) write ShieldEdge explanations in Hindi / Hinglish?

Two tests on the laptop's llama_main (x86, same .pte as the Pi):
  A. explain   - the normal ShieldEdge prompt plus "write in Hindi/Hinglish", reply pre-filled in that language
  B. translate - give Llama a correct English explanation and ask it only to translate it

Usage (from the repo root on harman-devs or main): python experiments/hindi_llm_probe/probe.py
Writes experiments/hindi_llm_probe/results_<device>.json
"""
import json, os, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT); os.chdir(ROOT)
import shieldedge.prompt_constructor as pc  # noqa: E402
from shieldedge.decision_engine import DecisionEngine  # noqa: E402
from shieldedge.device import device_slug  # noqa: E402
from shieldedge.llama_runner import LlamaAdvisoryRunner  # noqa: E402
from shieldedge.sms_detector import SMSDetector  # noqa: E402
from shieldedge.url_detector import URLDetector  # noqa: E402

LANG = {
    "hi": ("simple Hindi using Devanagari script", {"URL": "यह लिंक", "SMS": "यह संदेश"}),
    "hinglish": ("Hinglish: simple Hindi written in English (Roman) letters", {"URL": "Yeh link", "SMS": "Yeh message"}),
}
ENGLISH = [
    "This link pretends to be SBI net banking but uses a cheap .xyz web address that scammers often use. "
    "It asks you to log in, so it can steal your password.",
    "This message threatens to cut your electricity tonight and pushes you to call a private mobile number "
    "immediately. Real electricity boards do not ask you to call personal numbers.",
]


def main():
    r = LlamaAdvisoryRunner()
    if not r.has_executorch:
        sys.exit("ExecuTorch runner/model missing")
    u, s, eng = URLDetector("models/url_model.joblib"), SMSDetector("models/sms_pipeline.joblib"), DecisionEngine()
    cases = [u.predict("http://sbi-net-banking-update.xyz/login"),
             s.predict("Your electricity will be disconnected tonight at 9.30 pm. Call electricity officer 9823012938 immediately"),
             s.predict("Congratulations! You won Rs 25,00,000 in KBC Lucky Draw. Contact on WhatsApp 7019283746 to claim."),
             s.predict("Aapka SBI khata band ho jayega. Turant KYC update karo: http://sbi-kyc-help.xyz")]
    rows, base, base_prefix = [], pc.SYSTEM_PROMPT, dict(pc.REPLY_PREFIX)
    for lang, (desc, prefix) in LANG.items():
        pc.SYSTEM_PROMPT, pc.REPLY_PREFIX = base + f" Write your answer in {desc}.", prefix
        for det in cases:
            ev = eng.evaluate(det)
            t = time.time(); out = r.run_llm(pc.construct_prompt(ev), max_new_tokens=128)
            rows.append({"test": "explain", "lang": lang, "input_type": ev["input_type"], "verdict": ev["verdict"],
                         "seconds": round(time.time() - t, 1), "output": out["generated"].split("<|eot_id|>")[0].strip()})
        for text in ENGLISH:
            p = ("<|begin_of_text|><|start_header_id|>system<|end_header_id|>\n\nYou are a translator. Translate the "
                 f"user's text into {desc}. Keep names, web addresses and numbers exactly as they are. Output only the "
                 f"translation.<|eot_id|><|start_header_id|>user<|end_header_id|>\n\n{text}<|eot_id|>"
                 "<|start_header_id|>assistant<|end_header_id|>\n\n")
            t = time.time(); out = r.run_llm(p, max_new_tokens=160)
            rows.append({"test": "translate", "lang": lang, "source": text, "seconds": round(time.time() - t, 1),
                         "output": out["generated"].split("<|eot_id|>")[0].strip()})
    pc.SYSTEM_PROMPT, pc.REPLY_PREFIX = base, base_prefix
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), f"results_{device_slug()}.json")
    json.dump({"model": r.model_name, "rows": rows}, open(path, "w"), ensure_ascii=False, indent=1)
    for row in rows:
        print(f"--- {row['test']} {row['lang']}\n{row['output']}\n")
    print("wrote", path)


if __name__ == "__main__":
    main()
