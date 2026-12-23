"use strict";
const $ = (id) => document.getElementById(id);
const T = {
  en: { title: "Check a message",
        sender_label: "Who sent it? (optional: the name or number at the top of the SMS, e.g. VM-SBIINB or +91 98…)",
        unknown: "A number or UPI ID alone cannot be judged",
        unknown_note: "ShieldEdge has no report of it in this house. It is a scam if it asks for an OTP, UPI PIN, card details, money to 'receive' money, or a screen-sharing app such as AnyDesk. Paste the whole message for a proper check.",
        trust: "In this house ShieldEdge was right {r} of {n} times you told it.",
        fb_q: "Was this answer right?", fb_yes: "Yes, right", fb_no: "No, wrong",
        fb_save: "Also save an anonymised copy on this home device to help improve ShieldEdge (names, numbers and private link parts are removed; nothing leaves the house).",
        fb_thanks: "Thank you!", fb_saved: "Thank you! An anonymised copy was saved on this device.",
        fb_notsaved: "Thank you! The copy was not saved because it still looked personal.",
        report_title: "Report it", report_help: "Copy these details into a complaint at cybercrime.gov.in, Sanchar Saathi (Chakshu), or read them out when you call 1930.", copy: "Copy report details", copied: "Copied",
        speak: "Read it aloud", stop: "Stop reading",
        qr: "Check a QR code (photo or screenshot)", no_qr: "No QR code found in that picture. Try a closer, sharper photo.",
        qr_pay_note: "Only scan it if YOU want to pay them. You never need to scan a QR code to receive money.",
        home_title: "Home Wi-Fi", home_watching: "ShieldEdge is watching your home Wi-Fi. No problems found.",
        home_off: "The home Wi-Fi watch is not running on the ShieldEdge device.", home_alert: "Problem on your home Wi-Fi",
        home_alerts: "ShieldEdge found something on your home Wi-Fi:", prompt: "Paste the SMS, WhatsApp message or link you are unsure about:",
        check: "Check it", checking: "Checking…", private: "Checked on this home device. Nothing is sent to the internet.",
        what_to_do: "What to do", call: "Lost money? Call 1930 now", pin_help: "Enter the household PIN shown on the ShieldEdge device.",
        pin_go: "Continue", wrong_pin: "Wrong PIN. Try again.", too_many: "Too many tries. Wait a minute.",
        bad: "Danger: this looks like a scam", warn: "Be careful: this looks suspicious", safe: "No warning signs found",
        safe_note: "Still: never share an OTP, UPI PIN or password with anyone, even if they say they are from your bank.",
        empty: "Paste a message first.", error: "Could not check right now. Is the ShieldEdge device on?" },
  hi: { title: "संदेश जाँचें",
        sender_label: "किसने भेजा? (वैकल्पिक: SMS के ऊपर लिखा नाम या नंबर, जैसे VM-SBIINB या +91 98…)",
        unknown: "सिर्फ़ नंबर या UPI ID से फ़ैसला नहीं हो सकता",
        unknown_note: "इस घर में इसकी कोई शिकायत दर्ज नहीं है। अगर यह OTP, UPI PIN, कार्ड की जानकारी, पैसे पाने के लिए पैसे, या AnyDesk जैसा स्क्रीन-शेयरिंग ऐप माँगे, तो यह धोखाधड़ी है। सही जाँच के लिए पूरा संदेश चिपकाएँ।",
        trust: "इस घर में आपके बताए {n} में से {r} बार ShieldEdge सही था।",
        fb_q: "क्या यह जवाब सही था?", fb_yes: "हाँ, सही", fb_no: "नहीं, गलत",
        fb_save: "ShieldEdge को बेहतर बनाने के लिए इसकी गुमनाम कॉपी इसी घर के डिवाइस पर सहेजें (नाम, नंबर और लिंक के निजी हिस्से हटा दिए जाते हैं; कुछ भी घर से बाहर नहीं जाता)।",
        fb_thanks: "धन्यवाद!", fb_saved: "धन्यवाद! गुमनाम कॉपी इस डिवाइस पर सहेज ली गई।",
        fb_notsaved: "धन्यवाद! कॉपी सहेजी नहीं गई क्योंकि उसमें अब भी निजी जानकारी लग रही थी।",
        report_title: "शिकायत करें", report_help: "ये जानकारी cybercrime.gov.in या संचार साथी (चक्षु) की शिकायत में चिपकाएँ, या 1930 पर कॉल करते समय पढ़कर बताएँ।", copy: "शिकायत की जानकारी कॉपी करें", copied: "कॉपी हो गया",
        speak: "सुनें", stop: "रोकें",
        qr: "QR कोड जाँचें (फ़ोटो या स्क्रीनशॉट)", no_qr: "इस तस्वीर में कोई QR कोड नहीं मिला। पास से साफ़ फ़ोटो लें।",
        qr_pay_note: "इसे तभी स्कैन करें जब आप ख़ुद उन्हें पैसे देना चाहते हों। पैसे पाने के लिए कभी QR स्कैन नहीं करना पड़ता।",
        home_title: "घर का Wi-Fi", home_watching: "ShieldEdge आपके घर के Wi-Fi पर नज़र रख रहा है। कोई समस्या नहीं मिली।",
        home_off: "ShieldEdge डिवाइस पर घर के Wi-Fi की निगरानी चालू नहीं है।", home_alert: "घर के Wi-Fi पर समस्या",
        home_alerts: "ShieldEdge को आपके घर के Wi-Fi पर कुछ मिला है:", prompt: "जिस SMS, व्हाट्सऐप संदेश या लिंक पर शक है, उसे यहाँ चिपकाएँ:",
        check: "जाँचें", checking: "जाँच हो रही है…", private: "जाँच इसी घर के डिवाइस पर होती है। कुछ भी इंटरनेट पर नहीं भेजा जाता।",
        what_to_do: "क्या करें", call: "पैसे गए? अभी 1930 पर कॉल करें", pin_help: "ShieldEdge डिवाइस पर दिखाया गया घर का PIN डालें।",
        pin_go: "आगे बढ़ें", wrong_pin: "गलत PIN। फिर से कोशिश करें।", too_many: "बहुत ज़्यादा कोशिशें। एक मिनट रुकें।",
        bad: "ख़तरा: यह धोखाधड़ी लगती है", warn: "सावधान: यह संदिग्ध लगता है", safe: "कोई ख़तरे का संकेत नहीं मिला",
        safe_note: "फिर भी: OTP, UPI PIN या पासवर्ड किसी को न बताएँ, चाहे वह ख़ुद को बैंक से बताए।",
        empty: "पहले कोई संदेश चिपकाएँ।", error: "अभी जाँच नहीं हो पाई। क्या ShieldEdge डिवाइस चालू है?" },
  hinglish: { title: "Message check karein",
        sender_label: "Kisne bheja? (optional: SMS ke upar likha naam ya number, jaise VM-SBIINB ya +91 98…)",
        unknown: "Sirf number ya UPI ID se faisla nahi ho sakta",
        unknown_note: "Is ghar mein iski koi shikayat darj nahi hai. Agar yeh OTP, UPI PIN, card details, paise paane ke liye paise, ya AnyDesk jaisa screen-sharing app maange, toh yeh scam hai. Sahi check ke liye poora message paste karein.",
        trust: "Is ghar mein aapke bataye {n} mein se {r} baar ShieldEdge sahi tha.",
        fb_q: "Kya yeh jawab sahi tha?", fb_yes: "Haan, sahi", fb_no: "Nahi, galat",
        fb_save: "ShieldEdge ko behtar banane ke liye iski anonymous copy isi ghar ke device par save karein (naam, number aur link ke private hisse hata diye jaate hain; kuch bhi ghar se bahar nahi jaata).",
        fb_thanks: "Dhanyavaad!", fb_saved: "Dhanyavaad! Anonymous copy is device par save ho gayi.",
        fb_notsaved: "Dhanyavaad! Copy save nahi hui kyunki usmein ab bhi private jaankari lag rahi thi.",
        report_title: "Shikayat karein", report_help: "Yeh details cybercrime.gov.in ya Sanchar Saathi (Chakshu) ki shikayat mein paste karein, ya 1930 par call karte waqt padhkar batayein.", copy: "Report details copy karein", copied: "Copy ho gaya",
        speak: "Sunein", stop: "Rokein",
        qr: "QR code check karein (photo ya screenshot)", no_qr: "Is photo mein koi QR code nahi mila. Paas se saaf photo lein.",
        qr_pay_note: "Ise tabhi scan karein jab aap khud unhe paise dena chahte hon. Paise paane ke liye kabhi QR scan nahi karna padta.",
        home_title: "Ghar ka Wi-Fi", home_watching: "ShieldEdge aapke ghar ke Wi-Fi par nazar rakh raha hai. Koi problem nahi mili.",
        home_off: "ShieldEdge device par ghar ke Wi-Fi ki nigrani chalu nahi hai.", home_alert: "Ghar ke Wi-Fi par problem",
        home_alerts: "ShieldEdge ko aapke ghar ke Wi-Fi par kuch mila hai:", prompt: "Jis SMS, WhatsApp message ya link par shak hai, use yahan paste karein:",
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
  lang = b.dataset.lang; localStorage.setItem("se-lang", lang); applyLang(); pollHome(); showTrust();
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
                                           body: JSON.stringify({ text, lang, sender: $("sender").value.trim() }) });
    if (r.status === 401) { showPin(); return; }
    show(await r.json());
  } catch (e) {
    show({ verdict: "ERROR" });
  } finally {
    btn.disabled = false; btn.textContent = t("check");
  }
}

let lastCheck = null;  // {text, verdict}: what the feedback buttons refer to
async function sendFeedback(right) {
  if (!lastCheck) return;
  $("fbYes").disabled = $("fbNo").disabled = true;
  const save = $("fbSave").checked;
  localStorage.setItem("se-save", save ? "1" : "0");
  try {
    const r = await fetch("/api/feedback", { method: "POST", headers: { "Content-Type": "application/json" },
      // the text goes only to this home device: it keeps hashed scammer contacts, and a copy only if save is ticked
      body: JSON.stringify({ verdict: lastCheck.verdict, right, save, text: lastCheck.text }) });
    const d = await r.json();
    $("fbThanks").textContent = !save ? t("fb_thanks") : d.saved ? t("fb_saved") : t("fb_notsaved");
    if (d.stats) {
      const vals = Object.values(d.stats);
      trustStats = { right: vals.reduce((a, v) => a + v.right, 0), total: vals.reduce((a, v) => a + v.right + v.wrong, 0) };
      showTrust();
    }
  } catch (e) { $("fbThanks").textContent = t("fb_thanks"); }
}
$("more").addEventListener("click", async () => {
  const btn = $("more");
  btn.disabled = true;
  btn.textContent = "Thinking on this device… (about 3-10 s)";
  try {
    const r = await fetch("/api/explain", { method: "POST", headers: { "Content-Type": "application/json" },
                                            body: JSON.stringify({ text: $("msg").value.trim() }) });
    const d = await r.json();
    const out = $("moreText");
    out.hidden = false;
    out.textContent = r.status === 429 ? "Another explanation is running; try again in a few seconds."
      : d.explanation ? `${d.explanation} (${d.llm ? "Llama 3.2 1B, on this device" : "ShieldEdge template"}, ${d.seconds} s)`
      : "Could not explain this one.";
  } catch (e) {
    $("moreText").hidden = false; $("moreText").textContent = "Could not reach the ShieldEdge device.";
  } finally {
    btn.hidden = true;
  }
});
$("fbYes").addEventListener("click", () => sendFeedback(true));
$("fbNo").addEventListener("click", () => sendFeedback(false));
$("fbSave").checked = localStorage.getItem("se-save") === "1";

function show(d) {
  $("result").hidden = false;
  const v = $("verdict");
  const level = d.verdict === "SAFE" ? "safe" : ["SUSPICIOUS", "ERROR", "UNKNOWN"].includes(d.verdict) ? "warn" : "bad";
  v.className = "verdict " + level;
  v.textContent = d.verdict === "ERROR" ? t("error") : d.verdict === "UNKNOWN" ? t("unknown") : t(level);
  const info = (d.info || []).join(" ");
  $("explain").textContent = d.verdict === "UNKNOWN" ? t("unknown_note") : d.kind === "UPI_QR"
    ? [d.verdict === "SAFE" ? info : (d.explanation || info), t("qr_pay_note")].join(" ")
    : d.verdict === "SAFE" ? t("safe_note") : (d.explanation || "");
  const steps = $("steps");
  steps.replaceChildren();
  (d.steps || []).forEach((s) => { const li = document.createElement("li"); li.textContent = s; steps.append(li); });
  $("stepsTitle").hidden = !(d.steps || []).length;
  $("call1930").hidden = level !== "bad";
  $("caveat").textContent = d.caveat || "";
  const valid = ["SAFE", "SUSPICIOUS", "SCAM", "PHISHING"].includes(d.verdict);
  // Llama 3.2 1B explains in English only (Hindi/Hinglish use vetted text: the 1B model was unsafe there)
  $("more").hidden = !(lang === "en" && valid && d.verdict !== "SAFE" && !d.fromPhoto);
  $("more").disabled = false;
  $("more").textContent = "Explain in more detail (Llama on this device)";
  $("moreText").hidden = true;
  $("fbBox").hidden = !valid;
  $("fbYes").disabled = $("fbNo").disabled = false;
  $("fbThanks").textContent = "";
  lastCheck = valid ? { verdict: d.verdict, text: d.fromPhoto ? "" : $("msg").value.trim() } : null;
  $("reportBox").hidden = !d.report;
  $("reportText").value = d.report || "";
  $("copyReport").textContent = t("copy");
  if ("speechSynthesis" in window) { speechSynthesis.cancel(); $("speak").hidden = false; $("speak").textContent = t("speak"); }
  v.scrollIntoView({ behavior: "smooth", block: "start" });
}

let homeSeen = Number(sessionStorage.getItem("se-home-seen") || 0);
async function pollHome() {
  if ($("checkBox").hidden) return;
  let d;
  try { d = await fetch(`/api/home?lang=${lang}`).then((r) => r.json()); } catch (e) { return; }
  if (!d.enabled) { $("homeBox").hidden = true; return; }
  $("homeBox").hidden = false;
  const list = $("homeAlerts");
  list.replaceChildren();
  (d.alerts || []).slice().reverse().forEach((a) => {
    const card = document.createElement("div");
    card.className = "home-alert";
    const when = document.createElement("div"); when.className = "when"; when.textContent = a.time;
    const h = document.createElement("h3"); h.textContent = t("home_alert");
    const p = document.createElement("p"); p.textContent = a.explanation;
    const ol = document.createElement("ol");
    a.steps.forEach((s) => { const li = document.createElement("li"); li.textContent = s; ol.append(li); });
    card.append(when, h, p, ol);
    list.append(card);
  });
  const status = $("homeStatus");
  status.className = (d.alerts || []).length ? "hint" : "hint ok-line";
  status.textContent = !d.watching && !(d.alerts || []).length ? t("home_off")
    : (d.alerts || []).length ? t("home_alerts") : t("home_watching");
  const newest = Math.max(0, ...(d.alerts || []).map((a) => a.id));
  if (newest > homeSeen) {
    if (homeSeen && navigator.vibrate) navigator.vibrate([200, 100, 200]);
    homeSeen = newest; sessionStorage.setItem("se-home-seen", String(newest));
  }
}

// ------------------------------------------------------------- read aloud and large text
const VOICE_LANG = { en: "en-IN", hi: "hi-IN", hinglish: "en-IN" };
function speakResult() {
  if (!("speechSynthesis" in window)) return;
  if (speechSynthesis.speaking) { speechSynthesis.cancel(); $("speak").textContent = t("speak"); return; }
  const parts = [$("verdict").textContent, $("explain").textContent];
  const steps = [...$("steps").children].map((li, i) => `${i + 1}. ${li.textContent}`);
  if (steps.length) parts.push(t("what_to_do"), ...steps);
  const u = new SpeechSynthesisUtterance(parts.join(". "));
  u.lang = VOICE_LANG[lang];
  u.rate = 0.9;  // a little slower than default, easier to follow
  const voice = speechSynthesis.getVoices().find((v) => v.lang === u.lang || v.lang.startsWith(u.lang.split("-")[0]));
  if (voice) u.voice = voice;
  u.onend = u.onerror = () => { $("speak").textContent = t("speak"); };
  $("speak").textContent = t("stop");
  speechSynthesis.speak(u);
}
$("speak").addEventListener("click", speakResult);
$("copyReport").addEventListener("click", async () => {
  const box = $("reportText");
  try {
    if (navigator.clipboard && window.isSecureContext) await navigator.clipboard.writeText(box.value);
    else { box.select(); document.execCommand("copy"); }  // plain HTTP on the home network
    $("copyReport").textContent = t("copied");
  } catch (e) { box.select(); }
});
function setLarge(on) {
  document.body.classList.toggle("large", on);
  $("bigText").setAttribute("aria-pressed", String(on));
  localStorage.setItem("se-large", on ? "1" : "0");
}
$("bigText").addEventListener("click", () => setLarge(!document.body.classList.contains("large")));
setLarge(localStorage.getItem("se-large") === "1");

let trustStats = null;
function showTrust() {
  const el = $("trust");
  if (!trustStats || trustStats.total < 5) { el.hidden = true; return; }
  el.hidden = false;
  el.textContent = t("trust").replace("{r}", trustStats.right).replace("{n}", trustStats.total);
}

function showPin() { $("pinBox").hidden = false; $("checkBox").hidden = true; $("pin").focus(); }
function showCheck() { $("pinBox").hidden = true; $("checkBox").hidden = false; pollHome(); }
setInterval(pollHome, 15000);

$("pinForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const r = await fetch("/api/login", { method: "POST", headers: { "Content-Type": "application/json" },
                                        body: JSON.stringify({ pin: $("pin").value.trim() }) });
  if (r.ok) { $("pinErr").textContent = ""; showCheck(); if ($("msg").value.trim()) check(); return; }
  const d = await r.json().catch(() => ({}));
  $("pinErr").textContent = t(d.error === "too_many" ? "too_many" : "wrong_pin");
});
$("go").addEventListener("click", check);
$("qrIn").addEventListener("change", async () => {
  const file = $("qrIn").files[0];
  if (!file) return;
  const form = new FormData();
  form.append("image", file);
  form.append("lang", lang);
  const label = $("qrBtn");
  label.textContent = t("checking");
  try {
    const r = await fetch("/api/check-qr", { method: "POST", body: form });
    if (r.status === 401) { showPin(); return; }
    const d = await r.json();
    if (d.error === "no_qr") { show({ verdict: "NO_QR", explanation: "", steps: [] });
      $("verdict").className = "verdict warn"; $("verdict").textContent = t("no_qr"); $("explain").textContent = ""; }
    else show(Object.assign(d, { fromPhoto: true }));
  } catch (e) {
    show({ verdict: "ERROR" });
  } finally {
    label.textContent = t("qr"); $("qrIn").value = "";
  }
});

(async function start() {
  applyLang();
  const shared = takeShared();
  if (shared) $("msg").value = shared;
  const s = await fetch("/api/session").then((r) => r.json()).catch(() => ({ authed: false }));
  trustStats = s.feedback || null;
  showTrust();
  if (s.authed) { showCheck(); if (shared) check(); } else { showPin(); }
  if ("serviceWorker" in navigator && window.isSecureContext) navigator.serviceWorker.register("/sw.js").catch(() => {});
})();
