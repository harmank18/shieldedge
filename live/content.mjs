// node live/content.mjs MODEL_DIR: every message shown on the page must get the answer the page's story needs, in every language.
import { readFile } from "node:fs/promises";
import { Detector } from "./detector.js";
import { DRILL, LANGS, NUMBERS, SCENES, T } from "./text.js";

const d = await Detector.load(async (f) => { const b = await readFile(`${process.argv[2]}/${f}`); return b.buffer.slice(b.byteOffset, b.byteOffset + b.length); });
const wrong = [], check = (text, from, scam) => {
  const r = d.check(text, from);
  if ((r.level !== "QUIET") !== scam) wrong.push(`${scam ? "missed" : "false alarm"} (${r.verdict} ${r.score.toFixed(2)}) <${text}> ${r.signals}`);
};
for (const s of SCENES) if (s.text) check(s.text, s.from, !s.real);
for (const q of DRILL) for (const t of q.text) check(t, q.from, !!q.scam);
for (const [k, v] of [...Object.entries(T), ...NUMBERS.map(([v]) => [v[0], v])]) if (v.length !== LANGS.length) wrong.push(`${k} needs ${LANGS.length} languages`);
console.log(`${wrong.length} problems\n${wrong.join("\n")}`);
process.exit(wrong.length ? 1 : 0);
