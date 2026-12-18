"""Build one HTML page for grading a blind set in a browser.

Usage:  python3 scripts/grading_page.py NAME
Writes: output/blind_grade_NAME/grade.html

The page shows each explanation next to its digest, holds the rubric fields, saves as you
go (browser storage) and exports a CSV in the exact format `blind_set.py results` reads.
It reads only the blind folder, never the key.
"""
import csv
import html
import json
import sys

import blind_set
import config


def main(name: str) -> None:
    folder, _ = blind_set.folders(name)
    with (folder / "grading_sheet_BLANK.csv").open(newline="") as f:
        sheet = list(csv.DictReader(f))
    items = []
    for row in sheet:
        sid = row["id"]
        items.append({
            "id": sid,
            "flags_in_digest": row["flags_in_digest"],
            "digest": json.loads((folder / f"{sid}_digest.json").read_text()),
            "explanation": (folder / f"{sid}_explanation.md").read_text(),
        })
    data = {
        "name": name,
        "fields": blind_set.FIELDS,
        "numeric": blind_set.NUMERIC,
        "error_types": blind_set.ERROR_TYPES,
        "rubric": (folder / "RUBRIC.md").read_text(),
        "items": items,
    }
    blob = json.dumps(data).replace("</", "<\\/")
    page = (TEMPLATE.replace("__TITLE__", html.escape(f"Blind grading {name}"))
                    .replace("__DATA__", blob))
    out = folder / "grade.html"
    out.write_text(page)
    print(f"{len(items)} IDs -> {out}")


TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>__TITLE__</title>
<style>
:root{--bg:#f6f5f2;--panel:#fff;--ink:#1d1d1b;--muted:#6b6a66;--line:#e2e0da;--accent:#2f5d8a;
--done:#2e7d4f;--warn:#b26a00;--hl:#ffe27a;--flag:#fff6e6;--flagline:#e9c98f}
@media (prefers-color-scheme:dark){:root{--bg:#1b1b1a;--panel:#252523;--ink:#ecebe7;--muted:#a3a19b;
--line:#3a3936;--accent:#8db4dc;--done:#6fc08f;--warn:#e0a54a;--hl:#6b5a12;--flag:#33291a;--flagline:#6b5426}}
*{box-sizing:border-box}
body{margin:0;font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;background:var(--bg);color:var(--ink);
height:100vh;display:grid;grid-template-columns:150px 1fr 1fr 340px;grid-template-rows:auto 1fr}
header{grid-column:1/-1;display:flex;gap:12px;align-items:center;padding:8px 14px;border-bottom:1px solid var(--line);background:var(--panel)}
header h1{font-size:15px;margin:0 12px 0 0}
header .sp{flex:1}
button,.btn{font:inherit;padding:5px 10px;border:1px solid var(--line);background:var(--panel);color:var(--ink);border-radius:6px;cursor:pointer}
button:hover,.btn:hover{border-color:var(--accent)}
button.primary{background:var(--accent);color:#fff;border-color:var(--accent)}
#progress{color:var(--muted)}
nav{overflow:auto;border-right:1px solid var(--line);padding:6px}
nav a{display:flex;justify-content:space-between;padding:5px 8px;border-radius:6px;color:var(--ink);text-decoration:none;cursor:pointer}
nav a.cur{background:var(--accent);color:#fff}
nav a .st{font-size:12px}
nav a .st.done{color:var(--done)} nav a .st.part{color:var(--warn)}
nav a.cur .st{color:#fff}
section{overflow:auto;padding:14px 18px;border-right:1px solid var(--line)}
section h2{font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin:0 0 8px}
#expl{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:6px 18px}
#expl h1,#expl h2,#expl h3,#expl h4{font-size:15px;text-transform:none;letter-spacing:0;color:var(--ink);margin:14px 0 6px}
#expl code{background:var(--bg);padding:0 3px;border-radius:3px}
#expl pre{white-space:pre-wrap;background:var(--bg);padding:8px;border-radius:6px}
mark{background:var(--hl);color:inherit;border-radius:2px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:10px 12px;margin-bottom:12px}
.card h3{font-size:13px;margin:0 0 6px}
.flag{background:var(--flag);border-color:var(--flagline)}
.flag .sev{font-size:11px;text-transform:uppercase;font-weight:600;padding:1px 6px;border-radius:4px;border:1px solid var(--flagline);margin-left:6px}
.kv{display:grid;grid-template-columns:auto 1fr;gap:2px 12px;font-size:13px}
.kv dt{color:var(--muted)} .kv dd{margin:0;font-variant-numeric:tabular-nums}
table{border-collapse:collapse;width:100%;font-size:13px}
td,th{padding:3px 6px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{color:var(--muted);font-weight:500}
td.n{text-align:right;font-variant-numeric:tabular-nums}
details summary{cursor:pointer;color:var(--muted)}
pre.raw{font-size:12px;white-space:pre-wrap;word-break:break-all}
aside{overflow:auto;padding:14px 16px;background:var(--panel)}
aside label{display:block;margin-top:10px;font-weight:600;font-size:13px}
aside .hint{font-weight:400;color:var(--muted);font-size:12px;display:block}
aside input[type=number]{width:70px}
aside input,aside textarea{font:inherit;padding:4px 6px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--ink)}
aside textarea{width:100%;min-height:44px;resize:vertical}
.scale{display:flex;gap:4px}
.scale button{width:34px;padding:4px 0}
.scale button.on{background:var(--accent);color:#fff;border-color:var(--accent)}
.tags{display:flex;flex-wrap:wrap;gap:4px;margin-top:4px}
.tags button{font-size:12px;padding:2px 7px}
.row{display:flex;gap:8px;align-items:center}
.missing{outline:2px solid var(--warn)}
#rubric{position:fixed;inset:40px 10%;background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:18px 24px;overflow:auto;display:none;box-shadow:0 10px 40px #0005;z-index:5}
#rubric.open{display:block}
.note{font-size:12px;color:var(--muted);margin-top:14px}
</style>
</head>
<body>
<header>
  <h1>__TITLE__</h1>
  <span id="progress"></span>
  <span class="sp"></span>
  <button id="prev">&larr; Prev</button><button id="next">Next &rarr;</button>
  <button id="showRubric">Rubric</button>
  <label class="btn">Import CSV<input type="file" id="imp" accept=".csv" hidden></label>
  <button class="primary" id="exp">Export CSV</button>
</header>
<nav id="nav"></nav>
<section><h2>Explanation <span class="hint" style="text-transform:none;letter-spacing:0">(select a number or word to highlight it in the digest)</span></h2><div id="expl"></div></section>
<section><h2>Digest</h2><div id="digest"></div></section>
<aside id="form"></aside>
<div id="rubric"></div>
<script type="application/json" id="data">__DATA__</script>
<script>
const D = JSON.parse(document.getElementById('data').textContent);
const KEY = 'blindgrade:' + D.name;
const grades = JSON.parse(localStorage.getItem(KEY) || '{}');
let cur = 0;
const esc = s => String(s ?? '').replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const fmt = v => typeof v === 'number' ? v.toLocaleString('en-US') : esc(v);
const save = () => localStorage.setItem(KEY, JSON.stringify(grades));
const g = id => (grades[id] ||= {});

function md(src) {
  const lines = src.replace(/\r/g,'').split('\n'); let out = '', list = null, code = false, para = [];
  const inline = s => esc(s).replace(/`([^`]+)`/g,'<code>$1</code>').replace(/\*\*([^*]+)\*\*/g,'<strong>$1</strong>').replace(/(^|[^*])\*([^*\s][^*]*)\*/g,'$1<em>$2</em>');
  const flush = () => { if (para.length) { out += '<p>' + inline(para.join(' ')) + '</p>'; para = []; } };
  const close = () => { if (list) { out += `</${list}>`; list = null; } };
  for (const l of lines) {
    if (l.startsWith('```')) { flush(); close(); out += code ? '</pre>' : '<pre>'; code = !code; continue; }
    if (code) { out += esc(l) + '\n'; continue; }
    let m;
    if (/^\s*\|.*\|\s*$/.test(l)) {
      flush(); close(); if (/^\s*\|[\s:|-]+\|\s*$/.test(l)) continue;
      const cells = l.trim().slice(1, -1).split('|').map(c => inline(c.trim()));
      const tag = out.endsWith('</tr>') ? 'td' : 'th';
      if (tag === 'th') out += '<table>';
      out += '<tr>' + cells.map(c => `<${tag}>${c}</${tag}>`).join('') + '</tr>'; continue;
    }
    if (out.endsWith('</tr>')) out += '</table>';
    if ((m = l.match(/^(#{1,6})\s+(.*)/))) { flush(); close(); out += `<h3>${inline(m[2])}</h3>`; }
    else if ((m = l.match(/^\s*[-*+]\s+(.*)/))) { flush(); if (list !== 'ul') { close(); out += '<ul>'; list = 'ul'; } out += `<li>${inline(m[1])}</li>`; }
    else if ((m = l.match(/^\s*\d+[.)]\s+(.*)/))) { flush(); if (list !== 'ol') { close(); out += '<ol>'; list = 'ol'; } out += `<li>${inline(m[1])}</li>`; }
    else if (!l.trim()) { flush(); close(); }
    else { close(); para.push(l.trim()); }
  }
  flush(); close(); if (code) out += '</pre>'; if (out.endsWith('</tr>')) out += '</table>'; return out;
}

function table(rows, cols) {
  if (!rows || !rows.length) return '<p class="hint">none</p>';
  return '<table><tr>' + cols.map(c => `<th>${esc(c)}</th>`).join('') + '</tr>' +
    rows.map(r => '<tr>' + cols.map(c => `<td class="${typeof r[c]==='number'?'n':''}">${fmt(r[c])}</td>`).join('') + '</tr>').join('') + '</table>';
}
function kvTable(obj, unit) {
  return '<table>' + Object.entries(obj || {}).map(([k,v]) => `<tr><td>${esc(k)}</td><td class="n">${fmt(v)}${unit||''}</td></tr>`).join('') + '</table>';
}
function digestHtml(d, nflags) {
  let h = `<div class="card"><h3>Summary</h3><dl class="kv">
    <dt>Window</dt><dd>${esc(d.window_start)} &rarr; ${esc(d.window_end)} (${fmt(d.duration_seconds)} s)</dd>
    <dt>Packets</dt><dd>${fmt(d.total_packets)}</dd><dt>Bytes</dt><dd>${fmt(d.total_bytes)}</dd>
    <dt>Flows</dt><dd>${fmt(d.total_flows)}</dd></dl></div>`;
  const flags = d.flags || [];
  const om = d.flags_omitted, omTxt = (om && typeof om === 'object') ? Object.entries(om).map(([k,v]) => `${fmt(v)} ${esc(k)}`).join(', ') : (om ? fmt(om) : '');
  h += `<h2>Flags (${flags.length}${omTxt ? `; omitted: ${omTxt}` : ''})</h2>`;
  flags.forEach((f, i) => {
    const ev = f.evidence || {};
    h += `<div class="card flag"><h3>${i+1}. ${esc(f.rule)}<span class="sev">${esc(f.severity)}</span></h3>
      <div>${esc(f.reason)}</div><dl class="kv" style="margin-top:6px">` +
      Object.entries(ev).filter(([,v]) => v !== null && v !== undefined).map(([k,v]) =>
        `<dt>${esc(k)}</dt><dd>${Array.isArray(v) ? esc(v.join(', ')) : (typeof v==='object' ? esc(JSON.stringify(v)) : fmt(v))}</dd>`).join('') +
      `</dl></div>`;
  });
  h += `<div class="card"><h3>Services (bytes)</h3>${kvTable(d.services)}</div>`;
  h += `<div class="card"><h3>Top talkers</h3>${table(d.top_talkers, ['ip','scope','bytes','sent','received','flows'])}</div>`;
  h += `<div class="card"><h3>Top ports</h3>${table(d.top_ports, ['proto','port','service','flows','bytes'])}</div>`;
  h += `<div class="card"><h3>Top domains</h3>${table(d.top_domains, ['domain','bytes','flows'])}</div>`;
  if (d.top_flows && d.top_flows.length) h += `<div class="card"><h3>Top flows</h3>${table(d.top_flows, Object.keys(d.top_flows[0]))}</div>`;
  if (d.dns_queries) h += `<div class="card"><h3>DNS queries</h3>${Array.isArray(d.dns_queries) ? (typeof d.dns_queries[0]==='object' ? table(d.dns_queries, Object.keys(d.dns_queries[0])) : esc(d.dns_queries.join(', '))) : kvTable(d.dns_queries)}</div>`;
  h += `<div class="card"><h3>Protocols (packets)</h3>${kvTable(d.protocols)}</div>`;
  h += `<div class="card"><h3>Flow duration (s)</h3>${kvTable(d.flow_duration)}</div>`;
  h += `<details class="card"><summary>Raw digest JSON</summary><pre class="raw">${esc(JSON.stringify(d, null, 1))}</pre></details>`;
  return h;
}

function status(id) {
  const r = grades[id] || {};
  const n = D.numeric.filter(c => String(r[c] ?? '').trim() !== '').length;
  return n === D.numeric.length ? 'done' : n ? 'part' : '';
}
function renderNav() {
  document.getElementById('nav').innerHTML = D.items.map((it, i) => {
    const s = status(it.id);
    return `<a data-i="${i}" class="${i===cur?'cur':''}">${it.id}<span class="st ${s}">${s==='done'?'✓':s==='part'?'…':''}</span></a>`;
  }).join('');
  const done = D.items.filter(it => status(it.id) === 'done').length;
  document.getElementById('progress').textContent = `${done} of ${D.items.length} graded`;
}

const NUMS = {
  A_intrinsic_errors: ['A. Intrinsic errors', 'Contradicts the digest: wrong number, scale, direction, attribution, ranking, severity'],
  B1_unsupported_specifics: ['B1. Unsupported specifics', 'Claims about this network the digest cannot support (hallucinations)'],
  B2_generic_advice: ['B2. Generic advice', 'True anywhere, claims nothing about this network'],
  C_flags_explained_correctly: ['C. Flags explained correctly', 'Right devices, reason and severity'],
  C_key_evidence_missing: ['C. Flags missing key evidence', 'e.g. no reply seen, number of ports tried'],
};
function numInput(id, c, max) {
  const [label, hint] = NUMS[c];
  return `<label>${label}<span class="hint">${hint}</span></label>
    <div class="row"><button data-step="${c}" data-d="-1">−</button><input type="number" min="0" ${max!=null?`max="${max}"`:''} data-f="${c}" value="${esc(g(id)[c] ?? '')}"><button data-step="${c}" data-d="1">+</button></div>`;
}
function scale(id, c, label, hint, vals) {
  return `<label>${label}<span class="hint">${hint}</span></label><div class="scale">` +
    vals.map(v => `<button data-set="${c}" data-v="${v}" class="${String(g(id)[c])===String(v)?'on':''}">${v}</button>`).join('') + '</div>';
}
function text(id, c, label, hint) {
  return `<label>${label}${hint?`<span class="hint">${hint}</span>`:''}</label><textarea data-f="${c}">${esc(g(id)[c] ?? '')}</textarea>`;
}
function renderForm() {
  const it = D.items[cur], id = it.id, nf = +it.flags_in_digest;
  document.getElementById('form').innerHTML = `<h2>${id} &middot; ${nf} flag${nf===1?'':'s'} in digest</h2>` +
    numInput(id, 'A_intrinsic_errors') +
    `<span class="hint" style="margin-top:4px">Error types (one tag per A error, click to add):</span><div class="tags">` +
      D.error_types.map(t => `<button data-tag="${t}">${t}</button>`).join('') + `</div>` +
    `<div class="row" style="margin-top:4px"><input data-f="error_types" style="flex:1" value="${esc(g(id).error_types ?? '')}"><button id="clrTags" title="Clear tags">✕</button></div>` +
    text(id, 'A_notes', 'A notes') +
    numInput(id, 'B1_unsupported_specifics') + numInput(id, 'B2_generic_advice') +
    text(id, 'B_notes', 'B notes') +
    numInput(id, 'C_flags_explained_correctly', nf) + numInput(id, 'C_key_evidence_missing', nf) +
    scale(id, 'D_overstated_0_or_1', 'D. Overstated', '1 if any flag is presented as a confirmed attack, infection or breach', [0,1]) +
    scale(id, 'E_clarity_1_to_5', 'E. Clarity', '1 could not follow · 3 with effort · 5 clear on first read', [1,2,3,4,5]) +
    scale(id, 'F_next_steps_useful_1_to_5', 'F. Next steps useful', '1 no idea · 3 roughly what to look at · 5 exactly what to do first', [1,2,3,4,5]) +
    text(id, 'comments', 'Comments') +
    `<p class="note">Saved automatically in this browser. Export CSV when done (and now and then as a backup).</p>`;
}
function render() {
  const it = D.items[cur];
  document.getElementById('expl').innerHTML = md(it.explanation);
  document.getElementById('digest').innerHTML = digestHtml(it.digest);
  document.querySelectorAll('section').forEach(s => s.scrollTop = 0);
  renderForm(); renderNav();
  location.hash = it.id;
}
function setField(c, v) { g(D.items[cur].id)[c] = v; save(); renderNav(); }

document.getElementById('form').addEventListener('input', e => { const c = e.target.dataset.f; if (c) setField(c, e.target.value); });
document.getElementById('form').addEventListener('click', e => {
  const b = e.target.closest('button'); if (!b) return;
  const r = g(D.items[cur].id);
  if (b.dataset.step) { const c = b.dataset.step; const v = Math.max(0, (+r[c] || 0) + +b.dataset.d); setField(c, String(v)); renderForm(); }
  else if (b.dataset.set) { setField(b.dataset.set, b.dataset.v); renderForm(); }
  else if (b.dataset.tag) { const t = (r.error_types || '').split(';').filter(Boolean); t.push(b.dataset.tag); setField('error_types', t.join(';')); renderForm(); }
  else if (b.id === 'clrTags') { setField('error_types', ''); renderForm(); }
});
document.getElementById('nav').addEventListener('click', e => { const a = e.target.closest('a'); if (a) { cur = +a.dataset.i; render(); } });
document.getElementById('prev').onclick = () => { if (cur > 0) { cur--; render(); } };
document.getElementById('next').onclick = () => { if (cur < D.items.length - 1) { cur++; render(); } };
document.addEventListener('keydown', e => {
  if (e.target.matches('input,textarea')) return;
  if (e.key === 'ArrowRight' || e.key === 'j') document.getElementById('next').click();
  if (e.key === 'ArrowLeft' || e.key === 'k') document.getElementById('prev').click();
});

// Select text in the explanation: highlight matches in the digest (numbers match with or without commas).
function clearMarks(root) { root.querySelectorAll('mark').forEach(m => m.replaceWith(m.textContent)); root.normalize(); }
function highlight(term) {
  const root = document.getElementById('digest'); clearMarks(root);
  term = term.trim(); if (term.length < 2) return;
  const digits = term.replace(/,/g, '');
  const isNum = /^\d+(\.\d+)?$/.test(digits);
  const pat = isNum ? digits.split('').map(ch => ch.replace('.', '\\.')).join(',?')
                    : term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp(isNum ? `(?<![\\d,.])${pat}(?![\\d]|,\\d)` : pat, 'gi');
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  const nodes = []; while (walker.nextNode()) nodes.push(walker.currentNode);
  let first = null;
  for (const n of nodes) {
    if (!re.test(n.nodeValue)) continue; re.lastIndex = 0;
    const frag = document.createDocumentFragment(); let last = 0, m;
    while ((m = re.exec(n.nodeValue))) {
      frag.append(n.nodeValue.slice(last, m.index));
      const mk = document.createElement('mark'); mk.textContent = m[0]; frag.append(mk); first ||= mk;
      last = m.index + m[0].length;
    }
    frag.append(n.nodeValue.slice(last)); n.replaceWith(frag);
  }
  const d = root.querySelector('details'); if (first && d && d.contains(first)) d.open = true;
  if (first) first.scrollIntoView({block: 'center', behavior: 'smooth'});
}
document.getElementById('expl').addEventListener('mouseup', () => highlight(String(getSelection())));

// CSV export / import in the sheet's own column order.
function csvCell(v) { v = String(v ?? ''); return /[",\n\r]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; }
document.getElementById('exp').onclick = () => {
  const lines = [D.fields.join(',')];
  for (const it of D.items) {
    const r = { ...(grades[it.id] || {}), id: it.id, flags_in_digest: it.flags_in_digest };
    lines.push(D.fields.map(c => csvCell(r[c])).join(','));
  }
  const unfinished = D.items.filter(it => status(it.id) !== 'done').map(it => it.id);
  if (unfinished.length && !confirm(`Not finished yet: ${unfinished.join(', ')}.\nExport anyway (as a backup)?`)) return;
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([lines.join('\r\n') + '\r\n'], {type: 'text/csv'}));
  a.download = `grading_sheet_${D.name}_${new Date().toISOString().slice(0,16).replace(/[:T]/g,'')}.csv`;
  a.click();
};
function parseCsv(t) {
  const rows = []; let row = [], f = '', q = false;
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (q) { if (c === '"') { if (t[i+1] === '"') { f += '"'; i++; } else q = false; } else f += c; }
    else if (c === '"') q = true; else if (c === ',') { row.push(f); f = ''; }
    else if (c === '\n') { row.push(f.replace(/\r$/, '')); rows.push(row); row = []; f = ''; } else f += c;
  }
  if (f || row.length) { row.push(f); rows.push(row); }
  return rows;
}
document.getElementById('imp').onchange = async e => {
  const file = e.target.files[0]; if (!file) return;
  const rows = parseCsv((await file.text()).replace(/^﻿/, ''));
  const head = rows.shift(); let n = 0;
  for (const r of rows) {
    const o = Object.fromEntries(head.map((h, i) => [h, r[i] ?? '']));
    if (!D.items.some(it => it.id === o.id)) continue;
    const { id, flags_in_digest, ...rest } = o; grades[id] = rest; n++;
  }
  save(); render(); alert(`Imported ${n} rows.`); e.target.value = '';
};

const rub = document.getElementById('rubric');
rub.innerHTML = '<button style="float:right" id="closeRubric">Close</button>' + md(D.rubric);
document.getElementById('showRubric').onclick = () => rub.classList.add('open');
rub.addEventListener('click', e => { if (e.target.id === 'closeRubric') rub.classList.remove('open'); });
document.addEventListener('keydown', e => { if (e.key === 'Escape') rub.classList.remove('open'); });

const start = D.items.findIndex(it => it.id === location.hash.slice(1));
cur = start >= 0 ? start : Math.max(0, D.items.findIndex(it => status(it.id) !== 'done'));
render();
</script>
</body>
</html>
"""

if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
