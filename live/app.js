import { Detector } from "./detector.js";
import { house, PLACE } from "./house.js";
import { DRILL, LANGS, NUMBERS, PEOPLE, SCENES, T } from "./text.js";

const START = 240000;
const $ = (id) => document.getElementById(id);
const SCAM_TITLE = { APP: "scam_app", LINK: "scam_link", CONTACT: "scam_contact" };
let lang = 0, detector = null, on = false, scene = null, step = 0, tapped = false, own = null, drill = null;

const pick = (words) => words[lang];
const t = (key, value = "") => pick(T[key]).replace("{}", value);
/** Text always goes in as text, never as HTML: people paste scam messages here. */
function el(tag, cls, text, onclick) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text) e.textContent = text;
  if (onclick) e.addEventListener("click", onclick);
  return e;
}
const rupees = (n) => "₹" + n.toLocaleString("en-IN");

function check(text, from) {
  const start = performance.now(), result = detector.check(text, from);
  return { ...result, ms: Math.max(0.1, performance.now() - start).toFixed(1) };
}
const reasons = (r) => r.signals.filter((s) => s !== "Written in Devanagari script").slice(0, 3).map((s) => detector.say(s, LANGS[lang]));

function warning(r) {
  const scam = r.level === "SCAM", box = el("div", scam ? "warn" : "warn careful");
  box.append(el("strong", "", t(scam ? SCAM_TITLE[r.lure] : "careful")), el("p", "", reasons(r)[0]), el("p", "", detector.firstStep(r, LANGS[lang])));
  return box;
}

// ---------------------------------------------------------------- the home
const lost = () => scene && !on && step >= 1 && step >= (scene.story?.length ?? Infinity);

function drawPhone() {
  const out = [], s = scene;
  $("who").textContent = !s ? "" : !s.text ? t("home_page") : t("phone_of", pick(PEOPLE[s.to]));
  if (!detector || !s) out.push(el("p", "empty", detector ? t("phone_empty") : t("loading")));
  else {
    const r = s.text && on ? check(s.text, s.from) : null;
    if (r && r.level !== "QUIET") out.push(warning(r));
    if (s.text) {
      const sms = el("div", "sms");
      sms.append(el("small", "", s.from), el("span", "", s.text));
      out.push(sms);
      if (s.en && lang === 0) out.push(el("p", "gloss", t("meaning") + s.en));
    }
    if (r) out.push(el("p", "ms", t("checked", r.ms)));
    if (s.real) { if (on) out.push(el("p", "beat good", t("quiet"))); }
    else if (on) {
      if (s.alert) {
        const box = el("div", "warn");
        box.append(el("strong", "", pick(s.alert)), el("p", "", pick(s.alert_d)));
        out.push(box);
      }
      out.push(el("p", "beat", pick(s.saved)));
      if (s.lost) out.push(el("p", "beat good", t("safe_now")));
      if (r?.lure === "LINK") out.push(tapped ? el("p", "beat good", t("blocked", detector.links(s.text)[0].host))
        : el("button", "act", t("tap"), () => { tapped = true; draw(true); }));
    } else {
      s.story.slice(0, step).forEach((line) => out.push(el("p", "beat", pick(line))));
      if (!lost()) out.push(el("button", "act", t("next"), () => { step++; draw(true); }));
      else {
        if (s.lost) out.push(el("p", "beat bad", "−" + rupees(s.lost)));
        out.push(el("button", "act", t("again"), () => setShield(true)));
      }
    }
  }
  $("screen").replaceChildren(...out);
}

function draw(moveFocus = false) {
  drawPhone();
  if (moveFocus) { const b = $("screen").querySelector("button"); b?.focus({ preventScroll: true }); $("screen").lastElementChild.scrollIntoView({ block: "nearest" }); }
  $("on").setAttribute("aria-pressed", on);
  $("off").setAttribute("aria-pressed", !on);
  document.querySelector(".house").classList.toggle("guarded", on);
  document.querySelectorAll(".room").forEach((room) => room.classList.toggle("hit", !!lost() && room.id === `room-${scene.to}`));
  $("tvScreen").setAttribute("fill", lost() && scene.id === "tv" ? "#b9122b" : "#8fc7ff");
  $("money").textContent = rupees(START - (lost() ? scene.lost : 0));
  $("money").parentElement.classList.toggle("lost", !!lost() && scene.lost > 0);
  document.querySelectorAll("#picks button").forEach((b) => b.setAttribute("aria-pressed", b.dataset.id === scene?.id));
}

function deliver(next) {
  scene = next; step = 0; tapped = false;
  const mail = $("envelope"), [x, y] = PLACE[scene.id === "tv" ? "tv" : scene.to];
  mail.classList.remove("fly");
  mail.style.transform = "";
  mail.getBoundingClientRect();  // start again from the tower
  mail.classList.add("fly");
  mail.style.transform = `translate(${x}px, ${y}px)`;
  setTimeout(() => { if (scene === next) mail.classList.remove("fly"); }, 1100);
  draw();
  if (matchMedia("(max-width: 760px)").matches) $("phone").scrollIntoView();
}

function setShield(value) {
  on = value;
  if (scene) deliver(scene); else draw();
}

// ---------------------------------------------------------------- your own message
function drawOwn() {
  if (!own) return $("answer").replaceChildren(el("p", "empty", t("own_empty")));
  if (own === "need") return $("answer").replaceChildren(el("p", "empty", t("own_need")));
  const r = own, out = [], box = el("div", "safe"), why = reasons(r);
  if (r.level !== "QUIET") {
    out.push(warning(r));
    if (why.length > 1) {
      const list = el("ul");
      list.append(...why.slice(1).map((w) => el("li", "", w)));
      out.push(el("strong", "", t("why")), list);
    }
  } else if (r.unread) {
    box.className = "warn careful";
    box.append(el("strong", "", t("own_unread")), el("p", "", t("own_unread_d")));
    out.push(box);
  } else if (r.verdict === "SUSPICIOUS") {
    box.className = "warn careful";
    box.append(el("strong", "", t("own_unsure")), el("p", "", t(why.length ? "own_unsure_d" : "own_unsure_n")), ...why.map((w) => el("p", "", w)));
    out.push(box);
  } else {
    box.append(el("strong", "", t("own_safe")), el("div", "", t("own_safe_d")));
    out.push(box);
  }
  out.push(el("p", "ms", t("checked", r.ms)));
  $("answer").replaceChildren(...out);
}

// ---------------------------------------------------------------- Scam Drill
function drawDrill(moveFocus = true) {
  const card = $("card"), out = [];
  if (!drill) out.push(el("button", "act", t("start"), () => { drill = { i: 0, right: 0, answer: null }; drawDrill(); }));
  else if (drill.i === DRILL.length) {
    const shield = DRILL.filter((q) => (detector.check(pick(q.text), q.from).level !== "QUIET") === !!q.scam).length;
    const link = location.protocol === "https:" ? ` ${location.origin}${location.pathname}#drill` : "";
    const share = el("a", "plain", t("share"));
    share.href = "https://wa.me/?text=" + encodeURIComponent(t("share_text", drill.right) + link);
    share.target = "_blank";
    share.rel = "noopener noreferrer";
    const row = el("div", "row");
    row.append(share, el("button", "plain", t("retry"), () => { drill = { i: 0, right: 0, answer: null }; drawDrill(); }));
    out.push(el("p", "score", t("score", drill.right)), el("p", "", t("shield_score", shield)), el("p", "", t("helpline")), row);
  } else {
    const q = DRILL[drill.i], bar = el("progress"), sms = el("div", "sms"), two = el("div", "two");
    bar.max = DRILL.length;
    bar.value = drill.i + (drill.answer === null ? 0 : 1);
    bar.setAttribute("aria-label", t("of", drill.i + 1));
    sms.append(el("small", "", q.from), el("span", "", pick(q.text)));
    out.push(el("div", "ms", t("of", drill.i + 1)), bar, sms);
    if (drill.answer === null) {
      const choose = (scam) => () => { drill.answer = scam; if (scam === !!q.scam) drill.right++; drawDrill(); };
      two.append(el("button", "scam", t("scam"), choose(true)), el("button", "real", t("real"), choose(false)));
      out.push(two);
    } else {
      const right = drill.answer === !!q.scam;
      out.push(el("p", right ? "beat good" : "beat bad", t(right ? "right" : q.scam ? "wrong_scam" : "wrong_real")), el("p", "beat", pick(q.tip)),
        el("button", "act", t(drill.i + 1 === DRILL.length ? "finish" : "forward"), () => { drill.i++; drill.answer = null; drawDrill(); }));
    }
  }
  card.replaceChildren(...out);
  if (moveFocus) card.querySelector("button, a")?.focus({ preventScroll: true });
}

// ---------------------------------------------------------------- page
let failed = false, cached = false;
function drawNet() {
  const offline = detector && !navigator.onLine;
  $("net").classList.toggle("offline", offline);
  $("net").textContent = t(failed ? "failed" : !detector ? "loading" : offline ? "offline" : cached ? "ready" : "online");
}

function setLang(i) {
  lang = i;
  try { localStorage.setItem("lang", LANGS[i]); } catch { /* private window */ }
  document.documentElement.lang = ["en", "hi", "hi-Latn"][i];
  document.querySelectorAll("[data-lang]").forEach((b) => b.setAttribute("aria-pressed", b.dataset.lang === LANGS[i]));
  document.querySelectorAll("[data-t]").forEach((e) => { e.textContent = t(e.dataset.t); });
  $("picks").replaceChildren(...SCENES.map((s) => {
    const b = el("button", s.real ? "real" : "", pick(s.name), () => deliver(s));
    b.dataset.id = s.id;
    b.disabled = !detector;
    return b;
  }));
  $("numbers").replaceChildren(...NUMBERS.map(([name, value]) => {
    const row = el("tr");
    row.append(el("td", "", pick(name)), el("td", "", value));
    return row;
  }));
  $("try").disabled = !detector;
  drawNet(); draw(); drawOwn();
  if (detector) drawDrill(false);
}

$("houseArt").innerHTML = house;
document.querySelectorAll("[data-lang]").forEach((b) => b.addEventListener("click", () => setLang(LANGS.indexOf(b.dataset.lang))));
$("on").addEventListener("click", () => setShield(true));
$("off").addEventListener("click", () => setShield(false));
$("try").addEventListener("click", () => {
  own = $("msg").value.trim() ? check($("msg").value, $("from").value) : "need";
  drawOwn();
  $("answer").scrollIntoView({ block: "nearest" });
});
addEventListener("online", drawNet);
addEventListener("offline", drawNet);

let saved = null;
try { saved = localStorage.getItem("lang"); } catch { /* private window */ }
setLang(Math.max(0, LANGS.indexOf(saved ?? (navigator.language.startsWith("hi") ? "hi" : "en"))));

try {
  detector = await Detector.load(async (name) => {
    const r = await fetch(`model/${name}`);
    if (!r.ok) throw new Error(`${name}: ${r.status}`);
    return r.arrayBuffer();
  });
  for (const s of SCENES) if (s.text) detector.check(s.text, s.from);  // the browser prepares the patterns on first use
} catch (e) { failed = true; console.error(e); }
setLang(lang);
if (detector && "serviceWorker" in navigator) {
  try { await navigator.serviceWorker.register("sw.js"); await navigator.serviceWorker.ready; cached = true; drawNet(); } catch (e) { console.warn(e); }
}
