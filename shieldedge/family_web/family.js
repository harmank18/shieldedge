"use strict";
const $ = (id) => document.getElementById(id);
const T = {
  en: { title: "Check a message", prompt: "Paste the SMS, WhatsApp message or link you are unsure about:",
        check: "Check it", checking: "Checking…", private: "Checked on this home device. Nothing is sent to the internet.",
        what_to_do: "What to do", call: "Lost money? Call 1930 now", pin_help: "Enter the household PIN shown on the ShieldEdge device.",
        pin_go: "Continue", wrong_pin: "Wrong PIN. Try again.", too_many: "Too many tries. Wait a minute.",
        bad: "Danger: this looks like a scam", warn: "Be careful: this looks suspicious", safe: "No warning signs found",
        safe_note: "Still: never share an OTP, UPI PIN or password with anyone, even if they say they are from your bank.",
        empty: "Paste a message first.", error: "Could not check right now. Is the ShieldEdge device on?" },
  hi: { title: "संदेश जाँचें", prompt: "जिस SMS, व्हाट्सऐप संदेश या लिंक पर शक है, उसे यहाँ चिपकाएँ:",
        check: "जाँचें", checking: "जाँच हो रही है…", private: "जाँच इसी घर के डिवाइस पर होती है। कुछ भी इंटरनेट पर नहीं भेजा जाता।",
        what_to_do: "क्या करें", call: "पैसे गए? अभी 1930 पर कॉल करें", pin_help: "ShieldEdge डिवाइस पर दिखाया गया घर का PIN डालें।",
        pin_go: "आगे बढ़ें", wrong_pin: "गलत PIN। फिर से कोशिश करें।", too_many: "बहुत ज़्यादा कोशिशें। एक मिनट रुकें।",
        bad: "ख़तरा: यह धोखाधड़ी लगती है", warn: "सावधान: यह संदिग्ध लगता है", safe: "कोई ख़तरे का संकेत नहीं मिला",
        safe_note: "फिर भी: OTP, UPI PIN या पासवर्ड किसी को न बताएँ, चाहे वह ख़ुद को बैंक से बताए।",
        empty: "पहले कोई संदेश चिपकाएँ।", error: "अभी जाँच नहीं हो पाई। क्या ShieldEdge डिवाइस चालू है?" },
  hinglish: { title: "Message check karein", prompt: "Jis SMS, WhatsApp message ya link par shak hai, use yahan paste karein:",
        check: "Check karein", checking: "Check ho raha hai…", private: "Check isi ghar ke device par hota hai. Kuch bhi internet par nahi jaata.",
        what_to_do: "Kya karein", call: "Paise gaye? Abhi 1930 par call karein", pin_help: "ShieldEdge device par dikhaya gaya ghar ka PIN daalein.",
        pin_go: "Aage badhein", wrong_pin: "Galat PIN. Phir try karein.", too_many: "Bahut zyada try. Ek minute rukein.",
        bad: "Khatra: yeh scam lagta hai", warn: "Saavdhaan: yeh suspicious lagta hai", safe: "Koi khatre ka sign nahi mila",
        safe_note: "Phir bhi: OTP, UPI PIN ya password kisi ko na batayein, chahe woh khud ko bank se bataye.",
        empty: "Pehle koi message paste karein.", error: "Abhi check nahi ho paaya. Kya ShieldEdge device on hai?" },
};
let lang = localStorage.getItem("se-lang");
if (!T[lang]) lang = (navigator.language || "").startsWith("hi") ? "hi" : "en";
const t = (k) => T[lang][k];

function applyLang() {
  document.documentElement.lang = lang === "hinglish" ? "en" : lang;
  document.querySelectorAll("[data-t]").forEach((n) => { n.textContent = t(n.dataset.t); });
  document.querySelectorAll("[data-lang]").forEach((b) => b.classList.toggle("on", b.dataset.lang === lang));
}
document.querySelectorAll("[data-lang]").forEach((b) => b.addEventListener("click", () => {
  lang = b.dataset.lang; localStorage.setItem("se-lang", lang); applyLang();
  if (!$("result").hidden && $("msg").value.trim()) check();
}));

function takeShared() {
  const m = location.hash.match(/^#share=(.*)$/);
  if (!m) return "";
  history.replaceState(null, "", "/");  // do not keep the message in the address bar or history
  try { return decodeURIComponent(m[1]); } catch (e) { return ""; }
}

async function check() {
  const text = $("msg").value.trim();
  if (!text) { $("msg").focus(); $("msg").placeholder = t("empty"); return; }
  const btn = $("go");
  btn.disabled = true; btn.textContent = t("checking");
  try {
    const r = await fetch("/api/check", { method: "POST", headers: { "Content-Type": "application/json" },
                                           body: JSON.stringify({ text, lang }) });
    if (r.status === 401) { showPin(); return; }
    show(await r.json());
  } catch (e) {
    show({ verdict: "ERROR" });
  } finally {
    btn.disabled = false; btn.textContent = t("check");
  }
}

function show(d) {
  $("result").hidden = false;
  const v = $("verdict");
  const level = d.verdict === "SAFE" ? "safe" : d.verdict === "SUSPICIOUS" ? "warn" : d.verdict === "ERROR" ? "warn" : "bad";
  v.className = "verdict " + level;
  v.textContent = d.verdict === "ERROR" ? t("error") : t(level);
  $("explain").textContent = d.verdict === "SAFE" ? t("safe_note") : (d.explanation || "");
  const steps = $("steps");
  steps.replaceChildren();
  (d.steps || []).forEach((s) => { const li = document.createElement("li"); li.textContent = s; steps.append(li); });
  $("stepsTitle").hidden = !(d.steps || []).length;
  $("call1930").hidden = level !== "bad";
  $("caveat").textContent = d.caveat || "";
  v.scrollIntoView({ behavior: "smooth", block: "start" });
}

function showPin() { $("pinBox").hidden = false; $("checkBox").hidden = true; $("pin").focus(); }
function showCheck() { $("pinBox").hidden = true; $("checkBox").hidden = false; }

$("pinForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const r = await fetch("/api/login", { method: "POST", headers: { "Content-Type": "application/json" },
                                        body: JSON.stringify({ pin: $("pin").value.trim() }) });
  if (r.ok) { $("pinErr").textContent = ""; showCheck(); if ($("msg").value.trim()) check(); return; }
  const d = await r.json().catch(() => ({}));
  $("pinErr").textContent = t(d.error === "too_many" ? "too_many" : "wrong_pin");
});
$("go").addEventListener("click", check);

(async function start() {
  applyLang();
  const shared = takeShared();
  if (shared) $("msg").value = shared;
  const s = await fetch("/api/session").then((r) => r.json()).catch(() => ({ authed: false }));
  if (s.authed) { showCheck(); if (shared) check(); } else { showPin(); }
  if ("serviceWorker" in navigator && window.isSecureContext) navigator.serviceWorker.register("/sw.js").catch(() => {});
})();
