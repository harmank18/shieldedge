// The home, drawn as an open doll's house. Everything here is decoration; the page's text says what happens.
const person = ({ x, y, hair, extra = "", clothes, skin = "#b97a4c" }) => `
  <g transform="translate(${x} ${y})">
    <path d="M-52 96 C-52 48 -30 36 0 36 C30 36 52 48 52 96 Z" fill="${clothes}"/>
    <rect x="-9" y="20" width="18" height="24" fill="${skin}"/>
    ${hair}
    <ellipse rx="25" ry="29" fill="${skin}"/>
    <circle cx="-9" cy="-3" r="2.8" fill="#15224a"/><circle cx="9" cy="-3" r="2.8" fill="#15224a"/>
    <path class="ok" d="M-8 11 Q0 18 8 11" fill="none" stroke="#15224a" stroke-width="2.6" stroke-linecap="round"/>
    <path class="sad" d="M-8 16 Q0 9 8 16 M-15 -12 L-5 -9 M15 -12 L5 -9" fill="none" stroke="#15224a" stroke-width="2.6" stroke-linecap="round"/>
    ${extra}
    <g transform="translate(34 58) rotate(-12)"><rect x="-10" y="-18" width="20" height="36" rx="4" fill="#15224a"/><rect x="-7.500" y="-14" width="15" height="27" fill="#dff0ff"/></g>
  </g>`;
// The shade goes behind the person, so it never changes a face
const room = (id, x, y, wall, inside, who) => `<g class="room" id="room-${id}"><rect x="${x}" y="${y}" width="300" height="210" fill="${wall}"/>${inside}
  <rect class="dark" x="${x}" y="${y}" width="300" height="210" fill="#4a0716"/>${who}</g>`;
const windowAt = (x, y) => `<g transform="translate(${x} ${y})"><rect width="62" height="76" fill="#1d4aa8"/><rect x="6" y="6" width="50" height="64" fill="#bfe0ff"/><path d="M31 6 V70 M6 38 H56" stroke="#1d4aa8" stroke-width="5"/></g>`;

export const PLACE = { papa: [215, 215], mummy: [535, 215], dadi: [215, 445], rohan: [535, 445], tv: [120, 440] };

export const house = `<svg viewBox="0 0 760 600" role="img" aria-label="An open house: Papa and Mummy upstairs, Dadi with the TV and Rohan downstairs">
  <g fill="none" stroke="#1d4aa8" stroke-width="4"><path d="M694 600 L716 40 L738 600 M702 460 L734 540 M734 540 H698 M702 460 H730 M702 460 L734 540 M730 460 L698 540 M706 370 H726 M706 370 L730 460 M726 370 L702 460 M710 260 H723 M710 260 L726 370 M723 260 L706 370"/><path d="M694 48 Q716 20 738 48" /></g>
  <rect x="112" y="16" width="92" height="66" rx="8" fill="#15224a"/><path d="M112 34 H204 M112 50 H204 M112 66 H204" stroke="#3b4a78" stroke-width="3"/><path d="M122 82 V98 M194 82 V98" stroke="#15224a" stroke-width="8"/>
  <g transform="translate(560 56)"><path d="M0 42 V14" stroke="#15224a" stroke-width="6"/><path d="M-30 -14 A34 34 0 0 0 28 20 Z" fill="#f7fbff" stroke="#15224a" stroke-width="4"/><path d="M-2 4 L18 -18" stroke="#15224a" stroke-width="4"/></g>
  <path d="M256 98 V44 M476 98 V44 M256 50 Q366 72 476 50" fill="none" stroke="#15224a" stroke-width="4"/>
  <path d="M284 55 h44 v40 h-44 Z" fill="#d43f7a"/><path d="M340 60 h30 v30 h-30 Z" fill="#f7fbff"/><path d="M386 60 l46 -4 v36 l-46 2 Z" fill="#0a8f62"/>
  <rect x="28" y="96" width="652" height="26" fill="#e58a00"/><rect x="40" y="122" width="628" height="464" fill="#ffb52e"/>
  ${room("papa", 50, 134, "#9fdcc9", windowAt(74, 162) + `<rect x="150" y="296" width="176" height="48" rx="10" fill="#0d7a73"/>`, person({ x: 236, y: 246, clothes: "#f7fbff", skin: "#a86a3d",
    hair: `<path d="M-27 -4 C-30 -40 30 -40 27 -4 L22 -14 H-22 Z" fill="#26201d"/>`, extra: `<path d="M-13 9 Q-6 3 0 7 Q6 3 13 9 Q6 11 0 9 Q-6 11 -13 9" fill="#26201d"/>` }))}
  ${room("mummy", 360, 134, "#f8b0c4", `<rect x="360" y="284" width="300" height="60" fill="#c8557d"/><rect x="384" y="262" width="58" height="22" rx="4" fill="#f7fbff"/><path d="M394 262 v-18 h38 v18" fill="#15224a"/><path d="M378 158 h112 v8 h-112 Z" fill="#c8557d"/><path d="M388 134 h22 v24 h-22 Z M420 140 h18 v18 h-18 Z M450 136 h24 v22 h-24 Z" fill="#fff3d6"/>`, person({ x: 556, y: 246, clothes: "#d43f7a",
    hair: `<circle cx="0" cy="-34" r="13" fill="#26201d"/><path d="M-28 12 C-34 -42 34 -42 28 12 L22 -10 Q0 -24 -22 -10 Z" fill="#26201d"/>`, extra: `<circle cy="-14" r="3.6" fill="#b9122b"/><path d="M-50 90 C-40 56 -14 42 20 40 L30 46 C0 58 -22 74 -28 96 Z" fill="#ffb52e"/>` }))}
  ${room("dadi", 50, 366, "#ffe48c", `<g id="tv"><rect x="70" y="410" width="104" height="66" rx="4" fill="#15224a"/><rect x="77" y="417" width="90" height="52" fill="#8fc7ff" id="tvScreen"/><path d="M92 476 h60 v10 h-60 Z" fill="#15224a"/></g><rect x="62" y="486" width="122" height="90" fill="#c07a1e"/><path d="M62 530 h122" stroke="#8d5510" stroke-width="4"/>
    <g transform="translate(152 486)"><rect x="-6" y="-12" width="30" height="12" fill="#f7fbff" stroke="#15224a" stroke-width="2"/><path d="M-1 -12 v-14 M19 -12 v-14" stroke="#15224a" stroke-width="3"/></g>`, person({ x: 262, y: 478, clothes: "#7a5fb5", skin: "#c48a5e",
    hair: `<path d="M-29 14 C-36 -44 36 -44 29 14 L23 -10 Q0 -26 -23 -10 Z" fill="#eef1f7"/>`, extra: `<g fill="none" stroke="#15224a" stroke-width="2.400"><circle cx="-10" cy="-3" r="8"/><circle cx="10" cy="-3" r="8"/><path d="M-2 -3 h4"/></g>` }))}
  ${room("rohan", 360, 366, "#a9c8ff", windowAt(582, 392) + `<rect x="376" y="396" width="70" height="88" fill="#1d4aa8"/><path d="M411 412 l8 17 18 2 -13 13 3 18 -16 -9 -16 9 3 -18 -13 -13 18 -2 Z" fill="#ffb52e"/><rect x="360" y="548" width="300" height="28" fill="#7ea2e0"/>`, person({ x: 530, y: 478, clothes: "#e58a00",
    hair: `<path d="M-29 0 C-36 -30 -22 -44 -8 -38 C2 -48 34 -38 28 0 L20 -14 L8 -10 L-4 -16 L-20 -8 Z" fill="#26201d"/>`, extra: `<path d="M-28 2 C-34 -48 34 -48 28 2" fill="none" stroke="#b9122b" stroke-width="5"/><rect x="-34" y="-8" width="10" height="20" rx="4" fill="#b9122b"/><rect x="24" y="-8" width="10" height="20" rx="4" fill="#b9122b"/>` }))}
  <rect x="0" y="586" width="760" height="14" fill="#0a6b49"/>
  <path class="guard" d="M14 592 V84 H100 V4 H620 V84 H694 V592" fill="none" stroke="#0a8f62" stroke-width="12" stroke-linejoin="round"/>
  <g id="envelope"><rect x="-26" y="-18" width="52" height="36" rx="4" fill="#f7fbff" stroke="#15224a" stroke-width="4"/><path d="M-26 -16 L0 6 L26 -16" fill="none" stroke="#15224a" stroke-width="4"/></g>
</svg>`;
