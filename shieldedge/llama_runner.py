"""
On-device Llama advisory runner for ShieldEdge.

Runs Llama 3.2 1B-Instruct through the native ExecuTorch `llama_main` runner
(XNNPACK delegate, INT4 8da4w program by default), validates the generated
explanation and combines it with the vetted remediation playbook.

If the runner/model is missing, times out, or its output fails validation, the
deterministic template explanation is used instead, so the user always gets an
answer.
"""

import json
import os
import re
import subprocess
import sys
import tempfile
import time

from shieldedge.prompt_constructor import reply_prefix, reword
from shieldedge.advisory_playbook import format_advisory, remediation_steps, template_explanation
from shieldedge.url_detector import OFFICIAL_DOMAINS
from shieldedge import i18n

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ET_DIR = os.path.join(BASE_DIR, "executorch")

# Preferred program first. The bf16 program is kept only as a slow baseline.
PTE_CANDIDATES = [
    os.path.join(ET_DIR, "llama3_2_1b_int4.pte"),
    os.path.join(ET_DIR, "llama3_2_1b_bf16.pte"),
    os.path.join(ET_DIR, "llama3_2_1b.pte"),
]
DEFAULT_RUNNER_BIN = os.path.join(ET_DIR, "llama_main")
DEFAULT_TOKENIZER_PATH = os.path.join(BASE_DIR, "models", "Llama-3.2-1B-Instruct", "original", "tokenizer.model")

ASSISTANT_MARKER = "<|start_header_id|>assistant<|end_header_id|>"
MAX_NEW_TOKENS = int(os.environ.get("SHIELDEDGE_LLM_MAX_TOKENS", "96"))
MAX_STREAM_SENTENCES = 4  # keep in sync with clean_llm_text(max_sentences)
TIMEOUT_S = int(os.environ.get("SHIELDEDGE_LLM_TIMEOUT", "120"))


def llm_threads():
    """CPU threads passed to llama_main, or None for the runner's own default.

    SHIELDEDGE_LLM_THREADS overrides. On 64-bit Arm the default is 2: on the
    Raspberry Pi 5 (4x Cortex-A76) decode is memory-bound and runs faster with
    2 threads than 4 (14.9 vs 11.9 tok/s), which outweighs the slower prefill
    (results/llm_benchmark_raspberry-pi-5_*_t{1,2,4}.json).
    """
    env = os.environ.get("SHIELDEDGE_LLM_THREADS")
    if env:
        return env
    import platform

    return "2" if platform.machine() in ("aarch64", "arm64") else None

_URL_RE = re.compile(r"https?://|www\.|\b[a-z0-9-]+\.(com|in|xyz|top|net|org|info)\b", re.I)
_WORD_RE = re.compile(r"[a-z]{2,}|[\u0900-\u097F]+", re.I)
_HOST_RE = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", re.I)
_PHONE_RE = re.compile(r"\b\d{6,}\b")
_EMAIL_RE = re.compile(r"\S+@\S+\.\S+")
# Organisations the model must not bring up unless the evidence mentions them.
_ORG_RE = re.compile(r"\b(" + "|".join(sorted({b for b in OFFICIAL_DOMAINS if len(b) >= 3}, key=len, reverse=True))
                     + r"|state bank|rbi|cbi|police)\b", re.I)
_META_RE = re.compile(r"<evidence>|the item in|is incorrect because|this message this link|change the verdict"
                      r"|question or change"
                      # confused answers seen on the phone: about the detector, or reading a warning sign as the message's own advice
                      r"|\bverdict\b|\bdetector\b|\bconfidence\b|warning signs?\b|\bwarn(s|ing) you\b|\b(be|is) (cautious|wary)\b", re.I)
_CONTRADICT_RE = re.compile(
    r"\b(is|looks|appears|seems)\s+(completely\s+|totally\s+|perfectly\s+)?(safe|secure|legitimate|genuine|harmless)\b", re.I
)

# Negated, hedged or reported statements are fine: "not certain it is safe", "to imply that the message is legitimate"
_HEDGE_RE = re.compile(r"\b(not|never|no|whether|if|possible|possibly|may|might|could|"
                       r"imply|implies|implying|pretend\w*|believ\w*|think\w*|convinc\w*)\b|n't")


def _first_existing(paths):
    for p in paths:
        if os.path.exists(p):
            return p
    return None


def clean_llm_text(text: str, max_sentences: int = 4) -> str:
    """Remove chat tokens / markdown, drop an unfinished last sentence, cap length."""
    text = text.split("<|eot_id|>")[0]
    text = re.sub(r"<\|[^|]*\|>", " ", text)
    text = re.sub(r"[*#`_]+", "", text)
    text = re.sub(r"^\s*(explanation|\[explanation\])\s*:?\s*", "", text, flags=re.I)
    text = re.sub(r"\s+", " ", text).strip()
    sentences = re.split(r"(?<=[.!?])\s+", text)
    if sentences and not re.search(r"[.!?]$", sentences[-1]):
        sentences = sentences[:-1]  # truncated by the token budget
    return " ".join(sentences[:max_sentences]).strip()


# Words Llama may use on its own. Everything else must come from the warning signs: a 1B model that reaches for another
# word is nearly always inventing a fact ("a fake police agency", "a prepaid number"). Words about money, codes, apps,
# links and calls are left out on purpose, so they need a sign that supports them.
PLAIN_WORDS = set("""a an the this that these those it its you your they them their who which what when where how and or but so
if because as than then to of in on at by for from with without into over before after about is are was be been being has have had
do does did not no never will would can could may might should also only even just more most very all any one two like such
message link website address web connection network device qr
try tries trying hurry rush quick quickly fast scare scary panic threaten threat threatening pressure urgency urgent sense tempt
tempting promise promising offer offering trick tricking fool pretend pretending claim claiming look looks appear seem seems
sound sounds make makes making want wants hope hopes use uses using ask asks asking tell tells telling say says saying send sends
sending sent contain contains include includes lead leads come comes go goes take takes give gives get gets put stop check think
believe believing trust trusting act acting real fake genuine actually really common commonly often known way kind type tactic
scam scams scammer scammers someone somebody people person anyone anybody family word words name names thing something suspicious
risky unsafe harmful dangerous unusual attempt sign india lure intimidate convince deceive written purpose true scheme red flag click open see legitimate unofficial""".split())
# Another way to say something that a sign does say
SAME_AS = {"mobile": ["phone"], "install": ["download", "control", "help"], "otp": ["one", "time", "password", "code"], "upi": ["pay", "payment"],
           "pay": ["payment", "money"], "prize": ["reward"], "threaten": ["afraid"], "sbi": ["bank"], "hdfc": ["bank"], "icici": ["bank"],
           "encrypted": ["secure", "insecure", "unsecured", "encryption", "https"]}


def _stem(word: str) -> str:
    return re.sub(r"(ing|ed|es|s|e)$", "", word) if len(word) > 3 else word


def unsupported_words(text: str, evidence: dict) -> list:
    """Words in an explanation that are neither plain words nor in the detector's signs."""
    signals = list(evidence.get("signals", []))
    supplied = " ".join([evidence.get("target") or ""] + signals + [reword(s) for s in signals]).lower()
    # A web address may be quoted, but its parts are the scammer's words: "secure-login.weebly.com" must not let Llama say "secure"
    hosts = set(_HOST_RE.findall(supplied))
    supplied, text = _HOST_RE.sub(" ", supplied), _HOST_RE.sub(lambda m: " " if m.group(0) in hosts else m.group(0), text.lower())
    found = {_stem(w) for w in _WORD_RE.findall(supplied)}
    allowed = found | {_stem(w) for w in PLAIN_WORDS} | {_stem(w) for k, words in SAME_AS.items() if _stem(k) in found for w in words}
    return [w for w in _WORD_RE.findall(text.lower()) if _stem(w) not in allowed]


def validate_explanation(text: str, evidence: dict) -> list:
    """Return a list of problems; an empty list means the explanation is usable."""
    problems = []
    if len(text) < 25:
        problems.append("empty or too short")
    # Anything the detector itself supplied (target + signals) may be repeated.
    supplied = " ".join([evidence.get("target") or ""] + list(evidence.get("signals", []))).lower()
    lowered = text.lower()
    if _EMAIL_RE.search(text):
        problems.append("contains an e-mail address")
    if _META_RE.search(text):
        problems.append("talks about the prompt or detector instead of the item")
    if unsupported_words(text, evidence):
        problems.append("says something the detector did not find: " + ", ".join(unsupported_words(text, evidence)[:3]))
    if any(num not in supplied for num in _PHONE_RE.findall(text)):
        problems.append("contains a phone/number sequence not supplied by the detector")
    for m in _URL_RE.finditer(text):
        if m.group(0).lower() not in supplied:
            problems.append("mentions a link/domain not supplied by the detector")
            break
    for m in _ORG_RE.finditer(lowered):
        org = m.group(1).lower()
        if org not in supplied and not (org == "state bank" and "sbi" in supplied):
            problems.append(f"mentions '{org}', which is not in the evidence")
            break
    if evidence.get("verdict") != "SAFE":
        for m in _CONTRADICT_RE.finditer(lowered):
            before = re.split(r"[.!?]\s", lowered[max(0, m.start() - 40):m.start()])[-1]  # only this sentence counts
            if not _HEDGE_RE.search(before):
                problems.append("contradicts the detector verdict")
                break
    return problems


def parse_observer(output: str):
    m = re.search(r"PyTorchObserver\s+(\{.*?\})", output)
    if not m:
        return None
    try:
        raw = json.loads(m.group(1))
    except json.JSONDecodeError:
        return None
    return {
        "model_load_ms": raw.get("model_load_end_ms", 0) - raw.get("model_load_start_ms", 0),
        "ttft_ms": raw.get("first_token_ms", 0) - raw.get("inference_start_ms", 0),
        "generation_ms": raw.get("inference_end_ms", 0) - raw.get("inference_start_ms", 0),
        "prefill_tok_s": raw.get("prefill_token_per_sec"),
        "decode_tok_s": raw.get("decode_token_per_sec"),
        "prompt_tokens": raw.get("prompt_tokens"),
        "generated_tokens": raw.get("generated_tokens"),
    }


class LlamaAdvisoryRunner:
    def __init__(self, pte_model_path: str = None, executorch_runner_bin: str = None, tokenizer_path: str = None):
        self.pte_model_path = pte_model_path or _first_existing(PTE_CANDIDATES)
        self.executorch_runner_bin = executorch_runner_bin or DEFAULT_RUNNER_BIN
        self.tokenizer_path = tokenizer_path or DEFAULT_TOKENIZER_PATH
        self.has_executorch = bool(
            self.pte_model_path
            and os.path.exists(self.pte_model_path)
            and os.path.exists(self.executorch_runner_bin)
            and os.path.exists(self.tokenizer_path)
        )

    @property
    def model_name(self) -> str:
        return os.path.basename(self.pte_model_path) if self.pte_model_path else "none"

    # ------------------------------------------------------------------ LLM call
    def run_llm(self, prompt: str, max_new_tokens: int = MAX_NEW_TOKENS, stream=None, prefix: str = "") -> dict:
        """Run llama_main once. `stream` is an optional callable receiving generated text chunks.

        `prefix` is the pre-filled start of the assistant reply that ends the prompt; the
        runner echoes the prompt, so the text after the last assistant marker already
        contains it."""
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as tf:
            tf.write(prompt)
            prompt_path = tf.name

        env = os.environ.copy()
        env["LD_LIBRARY_PATH"] = f"{ET_DIR}:{env.get('LD_LIBRARY_PATH', '')}"
        cmd = [
            self.executorch_runner_bin,
            "--model_path", self.pte_model_path,
            "--tokenizer_path", self.tokenizer_path,
            "--prompt_file", prompt_path,
            "--max_new_tokens", str(max_new_tokens),
            "--temperature", "0",
        ]
        threads = llm_threads()
        if threads:
            cmd += ["--cpu_threads", threads]

        t0 = time.perf_counter()
        out_chunks = []
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
            emitted = 0
            n_markers = prompt.count(ASSISTANT_MARKER)  # the echoed prompt contains them all
            deadline = t0 + TIMEOUT_S
            while True:
                chunk = proc.stdout.read1(256)
                if not chunk:
                    break
                out_chunks.append(chunk.decode("utf-8", errors="replace"))
                if stream:
                    so_far = "".join(out_chunks)
                    if so_far.count(ASSISTANT_MARKER) >= n_markers:
                        visible = so_far.split(ASSISTANT_MARKER, n_markers)[n_markers]
                        visible = visible.split("PyTorchObserver")[0].split("<|eot_id|>")[0].lstrip()
                        # Only emit complete sentences so a token-budget cut-off is never shown.
                        ends = [m.end() for m in re.finditer(r"[.!?](\s|$)", visible)]
                        visible = visible[: ends[MAX_STREAM_SENTENCES - 1] if len(ends) >= MAX_STREAM_SENTENCES else (ends[-1] if ends else 0)]
                        if len(visible) > emitted:
                            stream(visible[emitted:])
                            emitted = len(visible)
                if time.perf_counter() > deadline:
                    proc.kill()
                    raise TimeoutError(f"llama_main exceeded {TIMEOUT_S}s")
            proc.wait(timeout=10)
            returncode = proc.returncode
        finally:
            try:
                os.remove(prompt_path)
            except OSError:
                pass

        output = "".join(out_chunks)
        generated = output.split(ASSISTANT_MARKER)[-1].split("PyTorchObserver")[0]
        return {
            "returncode": returncode,
            "raw_output": output,
            "generated": generated,
            "metrics": parse_observer(output),
            "wall_ms": (time.perf_counter() - t0) * 1000,
        }

    # ------------------------------------------------------------------ public API
    def generate_advisory(self, evidence: dict, prompt: str, stream=None, use_llm: bool = True, lang: str = "en") -> dict:
        if i18n.check_lang(lang) != "en":
            return self.localized_advisory(evidence, lang)
        steps = remediation_steps(evidence.get("input_type"), evidence.get("verdict"), evidence.get("signals"))
        caveat = evidence.get("caveat", "")
        result = {"source": "ShieldEdge template engine", "metrics": None, "validation": []}
        explanation = None

        if use_llm and self.has_executorch:
            try:
                run = self.run_llm(prompt, stream=stream, prefix=reply_prefix(evidence))
                result["metrics"] = run["metrics"]
                result["wall_ms"] = run["wall_ms"]
                if run["returncode"] != 0:
                    result["validation"] = [f"llama_main exited with code {run['returncode']}"]
                else:
                    candidate = clean_llm_text(run["generated"])
                    problems = validate_explanation(candidate, evidence)
                    result["validation"] = problems
                    result["llm_raw"] = candidate
                    if not problems:
                        explanation = candidate
                        result["source"] = f"Llama 3.2 1B-Instruct via ExecuTorch ({self.model_name})"
            except (OSError, TimeoutError, subprocess.SubprocessError) as exc:
                result["validation"] = [f"runner error: {exc}"]
                print(f"[ShieldEdge] Llama runner failed ({exc}); using template explanation.", file=sys.stderr)

        if explanation is None:
            explanation = template_explanation(evidence)
            if use_llm and self.has_executorch:
                result["source"] = "ShieldEdge template engine (Llama output rejected: " + "; ".join(result["validation"]) + ")"

        result["explanation"] = explanation
        result["remediation"] = steps
        result["advisory"] = format_advisory(explanation, steps, caveat)
        return result

    def template_advisory(self, evidence: dict, lang: str = "en") -> dict:
        """Fast path without the LLM (used by --fast and the REST API)."""
        return self.generate_advisory(evidence, prompt="", use_llm=False, lang=lang)

    @staticmethod
    def localized_advisory(evidence: dict, lang: str) -> dict:
        """Hindi / Hinglish advisory from the vetted translation layer (never from Llama; see i18n.py)."""
        verdict = evidence.get("verdict")
        explanation = i18n.template_explanation(evidence, lang)
        steps = i18n.remediation_steps(evidence.get("input_type"), verdict, lang, evidence.get("signals"))
        note = i18n.caveat(verdict, lang)
        return {
            "source": f"ShieldEdge vetted {'Hindi' if lang == 'hi' else 'Hinglish'} template",
            "metrics": None, "validation": [], "lang": lang,
            "explanation": explanation, "remediation": steps, "caveat": note,
            "advisory": i18n.format_advisory(explanation, steps, note, lang),
        }
