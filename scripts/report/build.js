#!/usr/bin/env node
// JSON 명세 → Word(.docx) 보고서. 사용: node build.js <spec.json> [--out <폴더>]
// 명세: { company, logo, out, docs: [ { file, title, subtitle, info:[[구분,내용]…], blocks:[…] } ] }
// 블록: {h1|h2|h3:"제목"} · {p:"문단"} · {bullets:["…", ["하위…"]]} · {numbered:["…"]} · {note:"…"}
//      {table:{head:[…], rows:[[…]|{group:"…"}], ratio:[…], num:[칸번호], boldLast, boldFirst}}
//      {pledge:"확약 문장"} · {sign:true} · {space:n}
// 상대 경로(logo · out)는 명세 파일 기준이다.
const fs = require('fs');
const path = require('path');
const R = require('./lib');

const args = process.argv.slice(2);
if (!args[0]) { console.error('사용: node build.js <spec.json> [--out <폴더>]'); process.exit(2); }
const specPath = path.resolve(args[0]);
const base = path.dirname(specPath);
const spec = JSON.parse(fs.readFileSync(specPath, 'utf8'));
const oi = args.indexOf('--out');
const outDir = oi > 0 ? path.resolve(args[oi + 1]) : path.resolve(base, spec.out || '.');
const rel = (p) => (p ? path.resolve(base, p) : null);

R.configure({ company: spec.company || '', logo: rel(spec.logo), logoHeight: spec.logoHeight || 32 });

function blocks(list) {
  const out = [];
  for (const b of list) {
    if (b.h1) out.push(R.H1(b.h1));
    else if (b.h2) out.push(R.H2(b.h2));
    else if (b.h3) out.push(R.H3(b.h3));
    else if (b.p !== undefined) out.push(R.P(b.p));
    else if (b.note) out.push(R.NOTE(b.note));
    else if (b.bullets) b.bullets.forEach((x) => (Array.isArray(x) ? x.forEach((y) => out.push(R.B(y, 1))) : out.push(R.B(x))));
    else if (b.numbered) b.numbered.forEach((x) => out.push(R.N(x)));
    else if (b.table) {
      const t = b.table;
      out.push(...R.T(t.head, t.rows, t.ratio || t.head.map(() => 1), { num: t.num, boldLast: t.boldLast, boldFirst: t.boldFirst }));
    } else if (b.pledge) out.push(R.PLEDGE(b.pledge));
    else if (b.sign) out.push(...R.SIGN(typeof b.sign === 'string' ? b.sign : undefined));
    else if (b.space) out.push(R.SP(b.space));
    else throw new Error('모르는 블록: ' + JSON.stringify(b).slice(0, 80));
  }
  return out;
}

(async () => {
  for (const d of spec.docs) {
    const children = [...R.cover(d.title, d.subtitle, d.info), ...blocks(d.blocks || [])];
    await R.build(path.join(outDir, d.file), d.title, children);
  }
})().catch((e) => { console.error(e.message); process.exit(1); });
