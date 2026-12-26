// The ShieldEdge SMS detector in the browser: a port of MobileModel.kt and Detector.kt (the Android app), which port
// shieldedge/sms_detector.py. Model, word lists and patterns come from models/export_sms_mobile.py; live/parity.mjs
// checks every score, verdict and reason against Python. The trained link model stays on the home device.

const W = "\\p{L}\\p{N}_";
const S = "\\x09-\\x0D\\x1C-\\x20\\x85\\xA0\\u1680\\u2000-\\u200A\\u2028\\u2029\\u202F\\u205F\\u3000";

/** Compiles a Python pattern so that \w \s \S \d \b . and $ match exactly what they match in Python (see PyRegex.kt). */
export function py(pattern, ignoreCase = false, flags = "") {
  let out = "", inClass = false;
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i];
    if (c === "\\") {
      const e = pattern[++i];
      out += e === "w" ? (inClass ? W : `[${W}]`) : e === "s" ? (inClass ? S : `[${S}]`) : e === "d" ? "\\p{Nd}"
        : e === "S" ? `[^${S}]` : e === "b" ? `(?:(?<![${W}])(?=[${W}])|(?<=[${W}])(?![${W}]))`
        : /[A-Za-z0-9^$\\.*+?()[\]{}|/]/.test(e) || (inClass && e === "-") ? `\\${e}` : e;
      continue;
    }
    if (c === "[") inClass = true; else if (c === "]") inClass = false;
    out += c === "." && !inClass ? "[^\\n]" : c === "$" && !inClass ? "(?=\\n?$)" : c;
  }
  return new RegExp(out, `u${ignoreCase ? "i" : ""}${flags}`);
}

// ---------------------------------------------------------------- text preparation
const INVISIBLE = /[\u00ad\u180e\u200b\u200e\u200f\u202a-\u202e\u2060-\u2064\ufeff]/g;
const JOINER = /(?<![\u0900-\u097F])[\u200c\u200d]|[\u200c\u200d](?![\u0900-\u097F])/g;
const SPACES = new RegExp(`[${S}]+`, "u");
const WA_MARK = py(String.raw`(?<![\w*_~])[*_~]+(?=[^\s*_~])|(?<=[^\s*_~])[*_~]+(?![\w*_~])`, false, "g");
const FORWARDED = py(String.raw`(?<![^\n])\s*forwarded( many times)?\s*(?![^\n])`, true, "g");
const SKIP_TOKEN = py(String.raw`://|www\.|@[\w\-]+\.[a-z]|\.[a-z]{2,}\b|^[Xx*]+\d+$`, true);
const UPI = py(String.raw`[\w.\-]+@(ok[a-z]+|upi|ybl|axl|paytm|ibl|apl|icici|sbi|hdfcbank|pthdfc|ptaxis|ptsbi|ptyes)\b`, true);
const M_EMAIL = py(String.raw`\b[\w.\-]+@[\w\-]+\.[\w.]+\b`, false, "g");
const M_URL = py(String.raw`(https?://\S+|www\.\S+|\b[a-z0-9\-]+(\.[a-z0-9\-]+)*\.(com|in|net|org|xyz|top|co|uk|info|ly|me|io|biz|online|site|shop|click|link)(/\S*)?)`, true, "g");
const M_PHONE = py(String.raw`\+?\d[\d\s\-]{8,}\d`, false, "g");
const M_NUM = py(String.raw`\b\d{5,}\b`, false, "g");
const NOT_KEPT = py(String.raw`[^\w\s?!₹.,\-:/@ऀ-ॿ]`, false, "g");
const MASK_TOKENS = { "<URL>": " xurlx ", "<PHONE_NUMBER>": " xphonex ", "<EMAIL_ADDRESS>": " xemailx ", "<NUMBER>": " xnumx " };
const LOOKALIKE = { 0: "o", 1: "i", 3: "e", 4: "a", 5: "s", 7: "t", "@": "a", $: "s" };

/** Python's strip(). */
const strip = (t) => t.replace(new RegExp(`^[${S}]+|[${S}]+$`, "gu"), "");

export function cleanText(text) {
  const t = text.normalize("NFKC").replace(INVISIBLE, "").replace(JOINER, "").replace(/[\ufe0e\ufe0f]/g, "").replace(/\p{So}/gu, " ");
  return strip(t.replace(WA_MARK, "").replace(FORWARDED, "").replace(/[ \t]{2,}/g, " "));
}

export const unlookalike = (text) => text.split(" ").map((tok) => {
  if (SKIP_TOKEN.test(tok) || UPI.test(tok)) return tok;
  const core = tok.replace(/^[.,!?;:()"']+|[.,!?;:()"']+$/g, "");
  if (!/^[A-Za-z0-9@$]+$/.test(core)) return tok;
  const letters = (core.match(/[A-Za-z]/g) || []).length, odd = (core.match(/[013457@$]/g) || []).length;
  if (letters < 2 || !odd || odd >= letters || /[2689]/.test(core)) return tok;
  return tok.split(core).join([...core].map((c) => LOOKALIKE[c] ?? c).join(""));
}).join(" ");

export function preprocess(text, mask = true) {
  let t = text;
  if (mask) {
    for (const [k, v] of Object.entries(MASK_TOKENS)) t = t.split(k).join(v);
    t = t.replace(M_EMAIL, " xemailx ").replace(M_URL, " xurlx ").replace(M_PHONE, " xphonex ").replace(M_NUM, " xnumx ");
  }
  return strip(t.toLowerCase().replace(NOT_KEPT, " "));
}

// ---------------------------------------------------------------- the trained model
class Model {
  constructor(meta, vocab, coef) {
    this.meta = meta;
    this.word = new Map(Object.entries(vocab.word));
    this.char = new Map(Object.entries(vocab.char));
    this.coef = coef;
    this.token = py(meta.token_pattern.replace("(?u)", ""), false, "g");
  }

  probability(raw) {
    const doc = preprocess(unlookalike(cleanText(raw)), this.meta.mask_links).toLowerCase();
    const x = [...this.tfidf(this.wordGrams(doc), this.word, 0), ...this.tfidf(this.charGrams(doc), this.char, this.meta.n_word)];
    const n = this.meta.n_word + this.meta.n_char;
    let sum = 0;
    this.meta.folds.forEach((f, k) => {
      let d = f.intercept;
      for (const [i, v] of x) d += this.coef[k * n + i] * v;
      sum += 1 / (1 + Math.exp(f.a * d + f.b));
    });
    return sum / this.meta.folds.length;
  }

  tfidf(counts, vocab, offset) {
    const feats = [];
    let square = 0;
    for (const [term, tf] of counts) {
      const v = vocab.get(term);
      if (!v) continue;
      const w = (1 + Math.log(tf)) * v[1];
      feats.push([offset + v[0], w]);
      square += w * w;
    }
    const norm = Math.sqrt(square) || 1;
    return feats.map(([i, w]) => [i, w / norm]);
  }

  wordGrams(doc) {
    const tokens = doc.match(this.token) || [], grams = new Map();
    for (let n = this.meta.word_ngram[0]; n <= this.meta.word_ngram[1]; n++)
      for (let i = 0; i + n <= tokens.length; i++) add(grams, tokens.slice(i, i + n).join(" "));
    return grams;
  }

  charGrams(doc) {
    const grams = new Map();
    for (const raw of doc.split(SPACES)) {
      if (!raw) continue;
      const w = ` ${raw} `;
      for (let n = this.meta.char_ngram[0]; n <= this.meta.char_ngram[1]; n++) {
        let offset = 0;
        add(grams, w.slice(0, n));
        while (offset + n < w.length) add(grams, w.slice(++offset, offset + n));
        if (!offset) break;
      }
    }
    return grams;
  }
}
const add = (m, k) => m.set(k, (m.get(k) || 0) + 1);

// ---------------------------------------------------------------- the rule layer
const UNEXPLAINED = "The wording resembles known scam messages, but no specific warning sign was found";
const DEVANAGARI = "Written in Devanagari script";
const TRUSTED = "Uses the name of a trusted organisation: ";

export class Detector {
  constructor(meta, vocab, coef, rules) {
    this.model = new Model(meta, vocab, coef);
    this.rules = rules;
    this.rx = Object.fromEntries(Object.entries(rules.patterns).map(([k, [p, i]]) => [k, py(p, i)]));
    this.all = Object.fromEntries(Object.entries(rules.patterns).map(([k, [p, i]]) => [k, py(p, i, "g")]));
    this.transactional = rules.transactional.map(([p, i]) => py(p, i));
    this.authority = rules.authority.map((w) => {
      const s = w.trim();
      return [w, s.length <= 4 && /^[\x00-\x7f]*$/.test(s) ? new RegExp(`(?<![a-z])${s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![a-z])`) : null];
    });
    this.translations = rules.translations.map(([p, hi, hinglish]) => [py(`^(?:${p})$`), { hi, hinglish }]);
  }

  /** Loads the exported files from a folder; fetchFile(name) resolves to an ArrayBuffer. */
  static async load(fetchFile) {
    const json = async (name) => JSON.parse(new TextDecoder().decode(await fetchFile(name)));
    const [meta, vocab, rules, coef] = await Promise.all([json("meta.json"), json("vocab.json"), json("rules.json"), fetchFile("coef.f32")]);
    return new Detector(meta, vocab, new Float32Array(coef), rules);
  }

  check(raw, sender = null) {
    const { rx, rules } = this, { threshold_scam: tScam, threshold_suspicious: tSusp } = this.model.meta;
    const text = cleanText(raw), view = unlookalike(text), lower = view.toLowerCase();
    const hits = (list) => list.filter((w) => lower.includes(w)).map((w) => w.trim());
    const urgency = hits(rules.urgency), reward = hits(rules.reward), hindi = rules.hindi.filter((w) => lower.includes(w));
    const orgs = [...new Set(this.authority.filter(([w, whole]) => (whole ? whole.test(lower) : lower.includes(w))).map(([w]) => w.trim()))].sort();
    const links = this.links(text), upi = rx.UPI_PATTERN.test(text);
    const anyPhone = text.replace(this.all.ACCOUNT_NUMBER, " ").match(rx.PHONE_PATTERN)?.[0];
    const phone = links.length ? undefined : anyPhone;
    const request = rx.REQUEST_PATTERNS.test(view) || rules.devanagari_request.some((w) => view.includes(w));
    const paymentAsk = rx.PAYMENT_ASK.test(view) || rx.DEVANAGARI_PAYMENT_ASK.test(view);
    const arrest = rx.VIDEO_CALL.test(view) && rx.LAW_THREAT.test(view), secrecy = rx.SECRECY.test(view);
    const advice = rx.ADVISORY.test(view) && rx.ADVISORY_SOURCE.test(lower) || rx.RECEIVE_DENIED.test(view), apk = rx.APK_PATTERN.test(text);
    const remote = rx.INSTALL_WORDS.test(view) ? view.match(rx.REMOTE_ACCESS_APPS)?.[1] : undefined;
    const receiveTrick = rx.RECEIVE_TRICK.test(view) && !rx.RECEIVE_DENIED.test(view);
    const lure = reward.length || paymentAsk || upi;  // an unknown but clean-looking domain is only risky next to a money lure
    const risky = [...links.filter((l) => l.reason && !l.weak), ...(lure ? links.filter((l) => l.weak) : [])];

    let signals = [];
    if (urgency.length) signals.push("Pressure or threat words: " + urgency.slice(0, 3).join(", "));
    if (reward.length) signals.push("Promises money, prizes or easy income: " + reward.slice(0, 3).join(", "));
    if (hindi.length) signals.push("Hindi/Hinglish pressure phrases: " + hindi.slice(0, 3).join(", "));
    if (orgs.length) signals.push(TRUSTED + orgs.slice(0, 3).map((o) => o.toUpperCase()).join(", "));
    for (const l of risky.slice(0, 2)) signals.push(`Contains a link to ${l.host}, which ${l.reason}`);
    if (upi) signals.push("Asks for money to a UPI ID"); else if (paymentAsk) signals.push("Asks you to send or pay money");
    if (phone) signals.push(`Asks you to contact a private mobile number (XXXXXX${phone.slice(-4)})`);
    const devanagari = /[\u0900-\u0963\u0966-\u097F]/.test(text);
    if (devanagari) signals.push(DEVANAGARI);
    if (arrest && !advice) signals.unshift("Threatens arrest by 'police' or 'CBI' over a video call; real officers never do this (digital arrest scam)");
    if (secrecy) signals.push("Tells you to keep it secret from family, a classic pressure trick");
    if (apk) signals.unshift("Asks you to install an app file (.apk) from outside the Play Store; it can read your OTPs and take over your phone");
    if (receiveTrick) signals.unshift("Says to scan a QR code or enter your UPI PIN to receive money; that only ever takes money out of your account");
    if (remote) signals.unshift(`Asks you to install a screen-sharing app (${remote.split(" ").map((w) => w[0].toUpperCase() + w.slice(1).toLowerCase()).join("")}); scammers use it to watch and control your phone`);

    // In the order of SMSDetector.predict
    let p = this.model.probability(raw);
    const quiet = () => { p = Math.min(p, tSusp - 0.01); };
    const rest = text.replace(this.all.URL_PATTERN, " ");
    const unread = (rest.match(this.all.UNREAD_SCRIPT) || []).length > (rest.match(this.all.READ_SCRIPT) || []).length;
    if (unread) { if (risky.length || (phone && orgs.length)) p = tSusp; else quiet(); }
    const pressure = urgency.length + reward.length + hindi.length > 0;
    const signs = pressure || orgs.length || request || paymentAsk || upi || links.length;
    if (!signs && (devanagari || (!anyPhone && !rx.MASKED.test(raw) && text.split(SPACES).filter(Boolean).length <= rules.short_chat_words))) quiet();
    const neverGenuine = apk || remote || receiveTrick;
    if (neverGenuine) p = Math.max(p, tScam);
    if (arrest && !advice) p = Math.max(p, tScam); else if (secrecy && (pressure || orgs.length)) p = Math.max(p, tSusp);
    if (advice && !(risky.length || paymentAsk || upi || neverGenuine || phone)) { quiet(); signals = []; }
    if (risky.length && (pressure || orgs.length || request)) p = Math.max(p, tScam);
    else if ((risky.length || upi || phone) && pressure && (orgs.length || request || paymentAsk)) p = Math.max(p, tScam);
    else if (paymentAsk && pressure) p = Math.max(p, tSusp);
    const dropTrusted = () => { signals = signals.filter((s) => !s.startsWith(TRUSTED)); };
    if (this.transactional.some((t) => t.test(view)) && !risky.length && !paymentAsk && !(anyPhone && pressure) && !neverGenuine) { quiet(); dropTrusted(); }
    const official = links.length && links.every((l) => !l.reason && !rules.open_platforms.includes(this.officialBrand(l.host)))
      && !(text.match(this.all.URL_PATTERN) || []).some((u) => u.includes("@"));
    if (official && !(upi || anyPhone || neverGenuine || arrest || secrecy || rx.SECRET_CODE.test(view))) quiet();

    const [kind, header] = this.sender(sender);
    const wants = pressure || request || paymentAsk || risky.length || upi || phone || neverGenuine;
    const notSenders = kind === "header" || !wants ? rules.not_senders : [];
    const named = orgs.filter((o) => /^[a-z]{3,}$/.test(o) && !notSenders.includes(o) && o !== "kyc" && o !== "pan");
    if (named.length) {
      const names = named.slice(0, 2).map((o) => o.toUpperCase()).join(", ");
      if (kind === "mobile") {
        p = Math.max(p, wants ? tScam : tSusp);
        signals.unshift(`Sent from a personal number but names ${names}; banks and offices use registered sender IDs`);
      } else if (kind === "header") {
        if (!named.some((o) => header.toLowerCase().includes(o.slice(0, 4)))) {
          p = Math.max(p, tSusp);
          signals.unshift(`The sender ID ${header} does not match ${names}, the name used in the message`);
        } else if (!(risky.length || paymentAsk || neverGenuine || arrest)) { quiet(); dropTrusted(); }
      }
    }
    if (p >= tScam && signals.every((s) => s === DEVANAGARI)) { p = tScam - 1e-3; signals.unshift(UNEXPLAINED); }
    const verdict = p >= tScam ? "SCAM" : p >= tSusp ? "SUSPICIOUS" : "SAFE";
    if (verdict === "SAFE") signals = signals.filter((s) => s.startsWith("Contains a link"));
    // Red needs a reason the person can see; amber: the model is sure without one, or a sign in a script it cannot read
    const level = verdict === "SCAM" ? "SCAM" : verdict === "SUSPICIOUS" && (unread || signals.includes(UNEXPLAINED)) ? "CAREFUL" : "QUIET";
    return { verdict, score: p, signals, unread, level, lure: apk || remote ? "APP" : links.length ? "LINK" : "CONTACT" };
  }

  /** One reason in the family's language ("hi", "hinglish" or "en"). */
  say(signal, lang) {
    if (lang === "en") return signal;
    for (const [pattern, words] of this.translations) {
      const m = signal.match(pattern);
      if (m) return m.slice(1).reduce((t, g, i) => t.split(`{${i + 1}}`).join(g ?? ""), words[lang]);
    }
    return signal;
  }

  firstStep(r, lang) {
    return this.rules.steps[lang][r.signals.some((s) => s.startsWith("Asks you to install")) ? 2 : r.verdict === "SUSPICIOUS" ? 1 : 0];
  }

  // ---------------------------------------------------------------- senders and links
  sender(sender) {
    const s = strip(sender ?? "").toUpperCase(), core = s.match(this.rx.SENDER_HEADER)?.[1];
    return core && /[A-Z]/.test(core) ? ["header", core] : this.rx.SENDER_MOBILE.test(s) ? ["mobile", ""] : ["", ""];
  }

  links(text) {
    const out = [];
    for (const m of text.match(this.all.URL_PATTERN) || []) {
      const token = m.replace(/[.,)]+$/, "");
      const host = (token.includes("://") ? token.slice(token.indexOf("://") + 3) : token).split(/[/?#]/)[0].split(":")[0]
        .toLowerCase().replace(/[^a-z0-9.-]/g, "").slice(0, 60);
      if (token.includes("@") || !host.includes(".")) continue;
      const bare = host.replace(/^www\./, ""), brand = this.impersonated(host), tlds = this.rules.suspicious_tlds;
      const link = (reason, weak = false) => out.push({ host, reason, weak });
      if (this.officialBrand(host)) link(null);
      else if (brand) link(`pretends to be ${brand.toUpperCase()} but is not an official ${brand.toUpperCase()} website`);
      else if (this.rules.shorteners.includes(host) || host.startsWith("t.me")) link("is a shortened or chat-group link that hides where it goes");
      else if (tlds.includes(this.registered(bare)[1]) || tlds.includes(bare.split(".").pop())) link("uses a cheap domain ending common in scams");
      else if (this.shared(bare)) link("is hosted on a free website platform");
      else if (/^[0-9]{1,3}(\.[0-9]{1,3}){3}$/.test(bare)) link("is a raw IP address");
      else link("is not a known official website", true);
    }
    return out;
  }

  registered(host) {
    const l = host.split(".").filter(Boolean);
    if (l.length < 2) return [host, l.at(-1) ?? ""];
    const two = l.slice(-2).join(".");
    return l.length >= 3 && this.rules.multi_part_tlds.includes(two) ? [l.slice(-3).join("."), two] : [two, l.at(-1)];
  }

  shared(host) { return this.rules.shared_hosting.some((d) => under(host, d)); }

  officialBrand(host) {
    if (this.shared(host)) return null;
    return this.rules.official.find(([, domains]) => domains.some((d) => under(host, d)))?.[0]
      ?? this.rules.restricted_endings.find((e) => host.endsWith(e)) ?? null;
  }

  impersonated(host) {
    if (this.officialBrand(host) || this.rules.all_official.includes(this.registered(host)[0])) return null;
    const tokens = host.match(/[a-z]+/g) || [], joined = tokens.join("");
    return this.rules.official.find(([b]) => (b.length <= 4
      ? tokens.some((t) => t === b || (t.startsWith(b) && this.rules.glue_words.includes(t.slice(b.length)))) : joined.includes(b)))?.[0] ?? null;
  }
}
const under = (host, domain) => host === domain || host.endsWith("." + domain);
