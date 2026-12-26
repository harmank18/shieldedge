// node live/parity.mjs MODEL_DIR PARITY_JSON: the browser detector must give Python's text, score, verdict and reasons.
import { readFile } from "node:fs/promises";
import { Detector, cleanText, preprocess, unlookalike } from "./detector.js";

const [dir, parity] = process.argv.slice(2);
const d = await Detector.load(async (f) => { const b = await readFile(`${dir}/${f}`); return b.buffer.slice(b.byteOffset, b.byteOffset + b.length); });
const cases = JSON.parse(await readFile(parity, "utf8")), wrong = [];
for (const c of cases) {
  const r = d.check(c.text, c.sender);
  const same = (what, a, b) => { if (JSON.stringify(a) !== JSON.stringify(b)) wrong.push(`${what} of <${c.text}>\n  ${JSON.stringify(a)}\n  ${JSON.stringify(b)}`); };
  same("prepared text", c.doc, preprocess(unlookalike(cleanText(c.text))));
  if (Math.abs(c.probability - d.model.probability(c.text)) >= 1e-6) wrong.push(`model score of <${c.text}>: ${c.probability} ${d.model.probability(c.text)}`);
  if (Math.abs(c.score - r.score) > 1e-4) wrong.push(`final score of <${c.text}>: ${c.score} ${r.score}`);
  same("verdict", c.verdict, r.verdict);
  same("unread", c.unread, r.unread);
  for (const lang of ["en", "hi", "hinglish"]) same(`reasons (${lang})`, c.signals[lang], r.signals.map((s) => d.say(s, lang)));
}
console.log(`${cases.length} cases, ${wrong.length} differences\n${wrong.slice(0, 8).join("\n")}`);
process.exit(wrong.length || cases.length < 700 ? 1 : 0);
