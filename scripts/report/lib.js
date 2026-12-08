// Word(.docx) 보고서 공통 서식 — 머리글(회사 로고 · 회사명) · 바닥글(문서명 · 쪽) · 표 · 글머리 · 서명란
// 사용: const R = require('./lib'); R.configure({ company: '회사명', logo: 'logo.png' }); … R.build(파일, 문서명, 블록들)
// 글 안의 **굵게** · `코드` 를 알아본다(겹쳐 쓰지 않는다 — **`x`** 는 안 됨).
const fs = require('fs');
const path = require('path');
const {
  Document, Packer, Paragraph, TextRun, ImageRun, Table, TableRow, TableCell, WidthType, ShadingType,
  AlignmentType, Header, Footer, PageNumber, BorderStyle, LevelFormat, PositionalTab,
  PositionalTabAlignment, PositionalTabRelativeTo, PositionalTabLeader, VerticalAlign, HeadingLevel,
} = require('docx');

const FONT = '맑은 고딕';
const MONO = 'Consolas';
const W = 9638; // A4 · 여백 2cm 의 본문 폭(DXA)
const NAVY = '1F2A44';
const GRAY = 'EEF1F5';
const LINE = 'B7BFCC';

const CFG = { company: '', logo: null, logoType: 'png', logoW: 0, logoH: 32 };

// 로고 그림의 가로 · 세로(px)를 파일 머리에서 읽는다(PNG · JPEG)
function imageSize(buf) {
  if (buf.slice(1, 4).toString() === 'PNG') return [buf.readUInt32BE(16), buf.readUInt32BE(20)];
  let i = 2;
  while (i < buf.length) {
    if (buf[i] !== 0xff) { i++; continue; }
    const m = buf[i + 1];
    if (m >= 0xc0 && m <= 0xc3) return [buf.readUInt16BE(i + 7), buf.readUInt16BE(i + 5)];
    i += 2 + buf.readUInt16BE(i + 2);
  }
  return [3, 1];
}

/** company: 머리글 오른쪽 · 바닥글 · 문서 작성자 / logo: PNG·JPEG 경로(없으면 회사명만) / logoHeight: 머리글 로고 높이(px, 기본 32) */
function configure({ company = '', logo = null, logoHeight = 32 } = {}) {
  CFG.company = company;
  CFG.logo = null;
  if (logo) {
    const buf = fs.readFileSync(logo);
    const [w, h] = imageSize(buf);
    CFG.logo = buf;
    CFG.logoType = /\.jpe?g$/i.test(logo) ? 'jpg' : 'png';
    CFG.logoH = logoHeight;
    CFG.logoW = Math.round((w / h) * logoHeight);
  }
}

function runs(text, base = {}) {
  const out = [];
  const re = /(\*\*[^*]+\*\*|`[^`]+`)/g;
  let last = 0, m;
  const s = String(text);
  while ((m = re.exec(s))) {
    if (m.index > last) out.push(new TextRun({ text: s.slice(last, m.index), ...base }));
    const t = m[0];
    if (t.startsWith('**')) out.push(new TextRun({ text: t.slice(2, -2), ...base, bold: true }));
    else out.push(new TextRun({ text: t.slice(1, -1), ...base, font: MONO, size: (base.size || 20) - 2 }));
    last = m.index + t.length;
  }
  if (last < s.length) out.push(new TextRun({ text: s.slice(last), ...base }));
  return out;
}

// 끝이 ':' 인 문단은 다음 표 · 목록과 같은 쪽에 둔다
const P = (text, o = {}) => new Paragraph({
  children: runs(text, o.run || {}),
  spacing: { before: o.before ?? 0, after: o.after ?? 100, line: 300 },
  alignment: o.align, indent: o.indent, keepNext: o.keepNext ?? /[:：]$/.test(String(text)), keepLines: true,
});
const H1 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_1, children: [new TextRun(t)] });
const H2 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_2, children: [new TextRun(t)] });
const H3 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_3, children: [new TextRun(t)] });
const B = (t, lvl = 0) => new Paragraph({ children: runs(t), numbering: { reference: 'bul', level: lvl }, spacing: { after: 60, line: 290 } });
const N = (t, ref = 'num') => new Paragraph({ children: runs(t), numbering: { reference: ref, level: 0 }, spacing: { after: 60, line: 290 } });
const SP = (n = 120) => new Paragraph({ children: [], spacing: { after: n } });
const NOTE = (t) => new Paragraph({
  children: runs(t, { size: 18, color: '4A5568' }), spacing: { before: 40, after: 120, line: 280 },
  border: { left: { style: BorderStyle.SINGLE, size: 12, color: LINE, space: 8 } }, indent: { left: 160 },
});

const border = { style: BorderStyle.SINGLE, size: 4, color: LINE };
const borders = { top: border, bottom: border, left: border, right: border };

function cell(text, w, o = {}) {
  const paras = String(text).split('\n').map((line) => new Paragraph({
    children: runs(line, { size: o.size || 17, bold: o.bold, color: o.color }),
    alignment: o.align, spacing: { after: 20, line: 260 },
  }));
  return new TableCell({
    children: paras, width: { size: w, type: WidthType.DXA }, borders,
    shading: o.fill ? { fill: o.fill, type: ShadingType.CLEAR, color: 'auto' } : undefined,
    margins: { top: 60, bottom: 60, left: 90, right: 90 }, columnSpan: o.span, verticalAlign: VerticalAlign.CENTER,
  });
}

/**
 * 표. head: 머리 칸들 · rows: 줄들(원소가 {group:'..'} 이면 묶음 줄) · ratio: 칸 너비 비율
 * opt.num: 오른쪽 맞춤 칸 번호 · opt.boldLast: 마지막 줄(합계) 굵게 · opt.boldFirst: 첫 칸 굵게
 * 줄은 쪽 사이에서 쪼개지지 않고 머리 줄은 쪽마다 되풀이된다.
 */
function T(head, rows, ratio, opt = {}) {
  const sum = ratio.reduce((a, b) => a + b, 0);
  const ws = ratio.map((r) => Math.floor((W * r) / sum));
  ws[ws.length - 1] += W - ws.reduce((a, b) => a + b, 0);
  const num = new Set(opt.num || []);
  const trs = [new TableRow({
    tableHeader: true,
    children: head.map((h, i) => cell(h, ws[i], { bold: true, color: 'FFFFFF', fill: NAVY, align: num.has(i) ? AlignmentType.RIGHT : undefined })),
  })];
  rows.forEach((r, ri) => {
    if (r && r.group) {
      trs.push(new TableRow({ cantSplit: true, children: [cell(r.group, W, { span: head.length, bold: true, fill: GRAY })] }));
      return;
    }
    const strong = opt.boldLast && ri === rows.length - 1;
    trs.push(new TableRow({
      cantSplit: true,
      children: r.map((c, i) => cell(c, ws[i], { align: num.has(i) ? AlignmentType.RIGHT : undefined, bold: strong || (opt.boldFirst && i === 0), fill: strong ? GRAY : undefined })),
    }));
  });
  return [new Table({ width: { size: W, type: WidthType.DXA }, columnWidths: ws, rows: trs }), SP(140)];
}

// 문서 머리: 제목 · 부제 · 개요 표([[구분, 내용]…])
function cover(title, sub, info) {
  const out = [new Paragraph({ children: [new TextRun({ text: title, size: 36, bold: true, color: NAVY })], spacing: { before: 120, after: 80 } })];
  if (sub) out.push(new Paragraph({ children: runs(sub, { size: 20, color: '4A5568' }), spacing: { after: 200 } }));
  if (info) out.push(...T(['구분', '내용'], info, [22, 78], { boldFirst: true }));
  return out;
}

// 확약 문장(위아래 줄) — 서명란과 같은 쪽에 둔다
const PLEDGE = (text) => new Paragraph({
  children: [new TextRun({ text, size: 21 })], spacing: { before: 120, after: 240, line: 360 }, keepNext: true, keepLines: true,
  border: { top: { style: BorderStyle.SINGLE, size: 6, color: NAVY, space: 8 }, bottom: { style: BorderStyle.SINGLE, size: 6, color: NAVY, space: 8 } },
});
// 서명란: 날짜 · 회사명 · 담당(날인) — 날짜 · 담당은 비워 사람이 채운다
function SIGN(company = CFG.company) {
  return [
    P('________년 ____월 ____일', { align: AlignmentType.RIGHT, after: 200, keepNext: true }),
    P(company ? `회사명: **${company}**` : '회사명: ____________________', { align: AlignmentType.RIGHT, after: 160, keepNext: true }),
    P('담당: ____________________ (인)', { align: AlignmentType.RIGHT, after: 160 }),
  ];
}

function tab() {
  return new PositionalTab({ alignment: PositionalTabAlignment.RIGHT, relativeTo: PositionalTabRelativeTo.MARGIN, leader: PositionalTabLeader.NONE });
}

function build(file, docTitle, children) {
  const head = [];
  if (CFG.logo) head.push(new ImageRun({ type: CFG.logoType, data: CFG.logo, transformation: { width: CFG.logoW, height: CFG.logoH }, altText: { title: CFG.company || 'logo', description: `${CFG.company} 로고`, name: 'logo' } }));
  if (CFG.company) head.push(new TextRun({ children: [tab(), CFG.company], size: 18, color: '4A5568', bold: true }));
  const header = new Header({
    children: [new Paragraph({ children: head, border: { bottom: { style: BorderStyle.SINGLE, size: 6, color: NAVY, space: 4 } }, spacing: { after: 120 } })],
  });
  const footer = new Footer({
    children: [new Paragraph({
      children: [
        new TextRun({ text: CFG.company ? `${CFG.company} · ${docTitle}` : docTitle, size: 16, color: '718096' }),
        new TextRun({ children: [tab(), PageNumber.CURRENT, ' / ', PageNumber.TOTAL_PAGES], size: 16, color: '718096' }),
      ],
      border: { top: { style: BorderStyle.SINGLE, size: 4, color: LINE, space: 4 } },
    })],
  });
  const doc = new Document({
    creator: CFG.company || 'security-sbom', title: docTitle,
    styles: {
      default: { document: { run: { font: FONT, size: 20 } } },
      paragraphStyles: [
        { id: 'Heading1', name: 'Heading 1', basedOn: 'Normal', next: 'Normal', quickFormat: true, run: { font: FONT, size: 28, bold: true, color: NAVY }, paragraph: { spacing: { before: 320, after: 140 }, keepNext: true, outlineLevel: 0 } },
        { id: 'Heading2', name: 'Heading 2', basedOn: 'Normal', next: 'Normal', quickFormat: true, run: { font: FONT, size: 23, bold: true, color: NAVY }, paragraph: { spacing: { before: 240, after: 100 }, keepNext: true, outlineLevel: 1 } },
        { id: 'Heading3', name: 'Heading 3', basedOn: 'Normal', next: 'Normal', quickFormat: true, run: { font: FONT, size: 21, bold: true, color: '2D3748' }, paragraph: { spacing: { before: 180, after: 80 }, keepNext: true, outlineLevel: 2 } },
      ],
    },
    numbering: {
      config: [
        { reference: 'bul', levels: [
          { level: 0, format: LevelFormat.BULLET, text: '•', alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 400, hanging: 240 } } } },
          { level: 1, format: LevelFormat.BULLET, text: '–', alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 800, hanging: 240 } } } },
        ] },
        { reference: 'num', levels: [{ level: 0, format: LevelFormat.DECIMAL, text: '%1.', alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 400, hanging: 300 } } } }] },
      ],
    },
    sections: [{
      properties: { page: { size: { width: 11906, height: 16838 }, margin: { top: 1134, bottom: 1134, left: 1134, right: 1134, header: 567, footer: 567 } } },
      headers: { default: header }, footers: { default: footer }, children,
    }],
  });
  fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
  return Packer.toBuffer(doc).then((buf) => { fs.writeFileSync(file, buf); console.log('wrote', file, buf.length); });
}

module.exports = { configure, P, H1, H2, H3, B, N, SP, NOTE, T, cover, PLEDGE, SIGN, build, CFG };
