"""Read, grade and question the models' explanations in a browser, on this machine only.

Starts a small web server and prints its address. Three modes:

  owner (default)   Real digests and explanations, labelled with the model names. For you.
  --blind           The anonymized copies in output/blind/, labelled A and B, with the digest.
                    For a grader who should not know which model wrote which. Run
                    `python3 scripts/scorecard.py --sheet NAME` first to make the copies.
  --participant     As --blind, but without the digest and with only the clarity and
                    usefulness questions (sections E and F of docs/scorecard.md). For outside
                    participants, who judge the explanation on its own.

Grades are saved as you go to output/grading_sheet_<grader>.csv (blind and participant)
or output/grading_open_<grader>.csv (owner), in the columns of docs/scorecard.md.
Questions to a model are answered by the same model, given the same digest, its own
explanation and the conversation so far, and are logged to logs/review_questions.csv.

The server listens on 127.0.0.1 only. --lan opens it to the home network, so a participant
can use their own device; only do that with --participant, which serves anonymized copies.

Usage: python3 scripts/review.py --grader NAME [--blind | --participant] [--port 8480] [--lan]
"""
import argparse
import csv
import ipaddress
import json
import re
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import requests

import config
import explain
from scorecard import SHEET_FIELDS

BLIND = config.OUTPUT_DIR / "blind"
QUESTION_LOG = config.LOGS_DIR / "review_questions.csv"
QUESTION_FIELDS = ["asked_at", "grader", "mode", "capture", "label", "model", "question",
                   "answer_tokens", "seconds", "truncated", "answer"]
ASK_MAX_TOKENS = 800
ASK_RULES = ("Answer the reader's follow-up question about this capture. The same rules apply: "
             "use only facts in the digest, copy numbers and addresses exactly, and say so if the "
             "digest cannot answer the question.")
# Outside owner mode the reader must not learn which model answered.
HIDE_IDENTITY = (" Never say which model you are, who made you, or what you were trained on. If asked, "
                 "say that you cannot tell during grading.")
MODEL_NAMES = re.compile(r"qwen|\bphi\b|phi-?\d|alibaba|tongyi|microsoft|openai", re.I)
WITHHELD = "(Answer withheld: it could reveal which model wrote this.)"
PARTICIPANT_FIELDS = ("E_clarity_1_to_5", "F_next_steps_useful_1_to_5", "comments")
_lock = threading.Lock()


# ---------- data ----------

def _model_tag(model: str) -> str:
    return model.replace(":", "-").replace("/", "-")


def load_items(mode: str) -> list[dict]:
    """One item per capture: its digest and its explanations, labelled for the mode."""
    items = []
    if mode == "owner":
        for digest_path in sorted(config.OUTPUT_DIR.glob("digest_*.json")):
            capture = digest_path.stem.removeprefix("digest_")
            answers = []
            for model in config.LLM_MODELS:
                md = config.OUTPUT_DIR / f"explain_{capture}_{_model_tag(model)}.md"
                if md.exists():
                    answers.append({"label": model, "model": model, "text": md.read_text()})
            if answers:
                items.append({"capture": capture, "digest": json.loads(digest_path.read_text()),
                              "answers": answers})
        return items

    key_path = BLIND / "key.csv"
    if not key_path.exists():
        raise SystemExit("No blind copies yet. Run: python3 scripts/scorecard.py --sheet NAME")
    key: dict[str, list[tuple[str, str]]] = {}
    with key_path.open(newline="") as f:
        for row in csv.DictReader(f):
            key.setdefault(row["capture"], []).append((row["label"], row["model"]))
    for capture, labels in sorted(key.items()):
        digest = json.loads((BLIND / f"{capture}_digest.json").read_text())
        answers = [{"label": label, "model": model, "text": (BLIND / f"{capture}_{label}.md").read_text()}
                   for label, model in sorted(labels)]
        items.append({"capture": capture, "digest": digest, "answers": answers})
    return items


def public_items(items: list[dict], mode: str) -> list[dict]:
    """What the page may see: no model names outside owner mode, no digest for participants."""
    out = []
    for it in items:
        answers = [{"label": a["label"], "text": a["text"]} for a in it["answers"]]
        out.append({"capture": it["capture"], "answers": answers,
                    "flags_in_digest": len(it["digest"].get("flags", [])),
                    "digest": None if mode == "participant" else it["digest"]})
    return out


def sheet_path(mode: str, grader: str) -> Path:
    safe = re.sub(r"[^A-Za-z0-9_-]", "_", grader)
    return config.OUTPUT_DIR / (f"grading_open_{safe}.csv" if mode == "owner" else f"grading_sheet_{safe}.csv")


def read_sheet(path: Path) -> dict[tuple[str, str], dict]:
    if not path.exists():
        return {}
    with path.open(newline="") as f:
        return {(r["capture"], r["label"]): r for r in csv.DictReader(f)}


def save_grade(path: Path, row: dict) -> None:
    with _lock:
        rows = read_sheet(path)
        current = rows.get((row["capture"], row["label"]), {k: "" for k in SHEET_FIELDS})
        current.update({k: str(v) for k, v in row.items() if k in SHEET_FIELDS})
        rows[(row["capture"], row["label"])] = current
        with path.open("w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=SHEET_FIELDS, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(sorted(rows.values(), key=lambda r: (r["capture"], r["label"])))


def ask(item: dict, answer: dict, question: str, history: list[dict], mode: str = "owner") -> dict:
    """Put a follow-up question to the model that wrote the answer."""
    digest = json.dumps(item["digest"], separators=(",", ":"))
    messages = [{"role": "system", "content": explain.SYSTEM_PROMPT + "\n" + ASK_RULES
                 + ("" if mode == "owner" else HIDE_IDENTITY)},
                {"role": "user", "content": f"Traffic digest:\n{digest}"},
                {"role": "assistant", "content": answer["text"]}]
    for turn in history[-6:]:  # keep the last three exchanges: older ones cost context
        messages.append({"role": "user", "content": turn["q"]})
        messages.append({"role": "assistant", "content": turn["a"]})
    messages.append({"role": "user", "content": question})
    body = {"model": answer["model"], "stream": False, "think": config.LLM_THINK, "messages": messages,
            "options": {"num_ctx": config.LLM_NUM_CTX, "num_predict": ASK_MAX_TOKENS,
                        "temperature": config.LLM_TEMPERATURE, "seed": config.LLM_SEED}}
    explain._unload_others(answer["model"])
    started = time.perf_counter()
    data = explain._chat(body)
    seconds = round(time.perf_counter() - started, 1)
    used = data.get("prompt_eval_count", 0) + data.get("eval_count", 0)
    return {"answer": data["message"]["content"].strip(), "seconds": seconds,
            "tokens": data.get("eval_count", 0),
            "truncated": used >= config.LLM_NUM_CTX or data.get("done_reason") == "length"}


def shown_answer(text: str, mode: str) -> str:
    return WITHHELD if mode != "owner" and MODEL_NAMES.search(text) else text


def fields_to_save(sent: dict, mode: str) -> dict:
    """Only the grades the page really sent, so an earlier grade is never blanked by a missing one."""
    allowed = PARTICIPANT_FIELDS if mode == "participant" else SHEET_FIELDS[3:]
    return {k: sent[k] for k in allowed if k in sent}


def host_allowed(host: str, port: int, lan: bool) -> bool:
    """True if the request was addressed to this server by number (or localhost), not by a site's
    name. A hostile page can point its own name at 127.0.0.1, but the browser still sends that name."""
    name, _, sent_port = host.rpartition(":") if re.search(r":\d+$", host) else (host, "", "80")
    if sent_port != str(port):
        return False
    if name in ("127.0.0.1", "localhost"):
        return True
    try:
        return lan and bool(ipaddress.IPv4Address(name))
    except ValueError:
        return False


# ---------- server ----------

def make_handler(items: list[dict], mode: str, grader: str, lan: bool = False):
    by_capture = {it["capture"]: it for it in items}
    path = sheet_path(mode, grader)
    page = PAGE.replace("__MODE__", mode).replace("__GRADER__", grader)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # keep the terminal quiet
            pass

        def _send(self, code: int, body: bytes, kind: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", kind)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, obj, code: int = 200) -> None:
            self._send(code, json.dumps(obj).encode(), "application/json")

        def _refused(self) -> bool:
            """Turn away requests that come from another website open in the same browser."""
            host, origin = self.headers.get("Host", ""), self.headers.get("Origin")
            if host_allowed(host, self.server.server_address[1], lan) and origin in (None, f"http://{host}"):
                return False
            self._send(403, b"forbidden", "text/plain")
            return True

        def do_GET(self):
            if self._refused():
                return
            if self.path in ("/", "/index.html"):
                self._send(200, page.encode(), "text/html; charset=utf-8")
            elif self.path == "/api/items":
                grades = {f"{c}|{l}": r for (c, l), r in read_sheet(path).items()}
                self._json({"mode": mode, "grader": grader, "sheet": path.name,
                            "items": public_items(items, mode), "grades": grades})
            else:
                self._send(404, b"not found", "text/plain")

        def do_POST(self):
            if self._refused():
                return
            # Other sites cannot send this type without the browser asking this server first.
            if self.headers.get_content_type() != "application/json":
                return self._json({"error": "send JSON"}, 415)
            length = int(self.headers.get("Content-Length", 0))
            try:
                payload = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                return self._json({"error": "bad JSON"}, 400)
            if not isinstance(payload, dict) or not isinstance(payload.get("fields", {}), dict):
                return self._json({"error": "bad JSON"}, 400)
            item = by_capture.get(payload.get("capture", ""))
            answer = next((a for a in item["answers"] if a["label"] == payload.get("label")), None) if item else None
            if not answer:
                return self._json({"error": "unknown capture or label"}, 404)

            if self.path == "/api/grade":
                row = fields_to_save(payload.get("fields", {}), mode)
                row.update(capture=item["capture"], label=answer["label"],
                           flags_in_digest=len(item["digest"].get("flags", [])))
                save_grade(path, row)
                return self._json({"saved": path.name})

            if self.path == "/api/ask":
                question = str(payload.get("question", "")).strip()[:2000]
                if not question:
                    return self._json({"error": "empty question"}, 400)
                try:
                    result = ask(item, answer, question, payload.get("history", []), mode)
                except requests.RequestException as exc:
                    return self._json({"error": f"Ollama did not answer: {exc}"}, 502)
                explain.append_csv(QUESTION_LOG, QUESTION_FIELDS, {
                    "asked_at": datetime.now().isoformat(timespec="seconds"), "grader": grader,
                    "mode": mode, "capture": item["capture"], "label": answer["label"],
                    "model": answer["model"], "question": question, "answer_tokens": result["tokens"],
                    "seconds": result["seconds"], "truncated": result["truncated"], "answer": result["answer"]})
                return self._json({**result, "answer": shown_answer(result["answer"], mode)})
            self._json({"error": "not found"}, 404)

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--grader", required=True, help="your name or initials, used in the sheet's file name")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--blind", action="store_true")
    group.add_argument("--participant", action="store_true")
    parser.add_argument("--port", type=int, default=8480)
    parser.add_argument("--lan", action="store_true", help="listen on the home network, not just this machine")
    args = parser.parse_args()
    mode = "participant" if args.participant else "blind" if args.blind else "owner"
    if args.lan and mode != "participant":
        raise SystemExit("--lan serves the page to the whole network. Use it only with --participant.")

    items = load_items(mode)
    host = "0.0.0.0" if args.lan else "127.0.0.1"
    server = ThreadingHTTPServer((host, args.port), make_handler(items, mode, args.grader, args.lan))
    print(f"{len(items)} captures, mode {mode}, grades -> {sheet_path(mode, args.grader)}")
    print(f"Open http://127.0.0.1:{args.port}/   (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


PAGE = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PacketTranslator review</title>
<style>
:root{--bg:#f6f6f4;--card:#fff;--text:#1b1b1b;--muted:#666;--line:#e2e2de;--accent:#257de0;--warn:#b3261e;--ok:#1e7a34}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;background:var(--bg);color:var(--text)}
header{position:sticky;top:0;z-index:2;background:var(--card);border-bottom:1px solid var(--line);padding:10px 18px;display:flex;gap:14px;align-items:center;flex-wrap:wrap}
header h1{font-size:16px;margin:0}header .meta{color:var(--muted);font-size:13px}
select,button,input,textarea{font:inherit}
select{padding:5px 8px;border:1px solid var(--line);border-radius:6px;background:#fff;max-width:340px}
button{padding:5px 12px;border:1px solid var(--line);border-radius:6px;background:#fff;cursor:pointer}
button.primary{background:var(--accent);border-color:var(--accent);color:#fff}
button:disabled{opacity:.5;cursor:default}
main{padding:16px 18px;max-width:1500px;margin:0 auto}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px;margin-bottom:14px}
.card h2{font-size:15px;margin:0 0 8px}
details summary{cursor:pointer;font-weight:600}
.facts{display:grid;grid-template-columns:repeat(auto-fill,minmax(170px,1fr));gap:6px 18px;margin:8px 0}
.facts div span{display:block;color:var(--muted);font-size:12px}
table{border-collapse:collapse;width:100%;font-size:13px}td,th{border-bottom:1px solid var(--line);padding:4px 6px;text-align:left;vertical-align:top}
th{color:var(--muted);font-weight:600}
code{font:12px/1.4 ui-monospace,Consolas,monospace;background:#f0f0ec;padding:1px 4px;border-radius:4px;word-break:break-all}
.cols{display:grid;grid-template-columns:repeat(auto-fit,minmax(460px,1fr));gap:14px}
.answer h3{font-size:14px;margin:14px 0 4px}.answer p{margin:6px 0}.answer ol,.answer ul{margin:6px 0;padding-left:22px}
.label{display:inline-block;font-weight:700;background:var(--text);color:#fff;border-radius:6px;padding:1px 9px;margin-right:6px}
.grade{border-top:1px solid var(--line);margin-top:12px;padding-top:10px}
.grade .row{display:grid;grid-template-columns:230px 1fr;gap:8px;align-items:start;margin:6px 0}
.grade .row label{font-size:13px}.grade .row small{display:block;color:var(--muted);font-size:12px}
.grade input[type=number]{width:80px;padding:3px 6px;border:1px solid var(--line);border-radius:6px}
.grade textarea{width:100%;min-height:38px;padding:4px 6px;border:1px solid var(--line);border-radius:6px}
.scale{display:flex;gap:4px}.scale label{border:1px solid var(--line);border-radius:6px;padding:2px 9px;cursor:pointer}
.scale input{display:none}.scale input:checked+span{font-weight:700;color:var(--accent)}
.status{font-size:12px;color:var(--muted);margin-left:8px}.status.ok{color:var(--ok)}.status.err{color:var(--warn)}
.chat{border-top:1px solid var(--line);margin-top:12px;padding-top:10px}
.chat .q{font-weight:600;margin-top:8px}.chat .a{background:#f3f6fb;border-radius:8px;padding:6px 10px;margin:4px 0}
.chat textarea{width:100%;min-height:52px;padding:6px;border:1px solid var(--line);border-radius:6px;margin-top:6px}
.note{color:var(--muted);font-size:13px}
</style></head><body>
<header>
  <h1>PacketTranslator review</h1>
  <select id="pick" aria-label="Capture"></select>
  <button id="prev" type="button">&larr; Previous</button><button id="next" type="button">Next &rarr;</button>
  <span class="meta" id="meta"></span>
</header>
<main id="main"><p class="note">Loading…</p></main>
<script>
const MODE="__MODE__", GRADER="__GRADER__";
let DATA=null, idx=0; const chats={};
const esc=s=>String(s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const fmt=n=>typeof n==="number"?n.toLocaleString("en-US"):esc(n);

function md(text){ // small Markdown subset: headings, lists, bold, inline code, paragraphs
  const inline=s=>esc(s).replace(/`([^`]+)`/g,"<code>$1</code>").replace(/\*\*([^*]+)\*\*/g,"<strong>$1</strong>").replace(/\*([^*]+)\*/g,"<em>$1</em>");
  let html="",list=null;
  const close=()=>{if(list){html+=`</${list}>`;list=null}};
  for(const raw of text.split("\n")){
    const line=raw.trimEnd(); let m;
    if(!line.trim()){close();continue}
    if((m=line.match(/^#{1,6}\s+(.*)/))){close();html+=`<h3>${inline(m[1])}</h3>`;continue}
    if((m=line.match(/^\s*\d+\.\s+(.*)/))){if(list!=="ol"){close();html+="<ol>";list="ol"}html+=`<li>${inline(m[1])}</li>`;continue}
    if((m=line.match(/^\s*[-*]\s+(.*)/))){if(list!=="ul"){close();html+="<ul>";list="ul"}html+=`<li>${inline(m[1])}</li>`;continue}
    if(list&&/^\s{2,}/.test(raw)){html=html.replace(/<\/li>$/,"<br>"+inline(line.trim())+"</li>");continue}
    close();html+=`<p>${inline(line)}</p>`;
  }
  close();return html;
}

function digestCard(d){
  if(!d) return "";
  const facts=[["Window",`${esc(d.window_start)} → ${esc(d.window_end)}`],["Duration",`${fmt(d.duration_seconds)} s`],
    ["Packets",fmt(d.total_packets)],["Bytes",fmt(d.total_bytes)],["Flows",fmt(d.total_flows)],["Flags",fmt(d.flags.length)]];
  const svc=Object.entries(d.services||{}).map(([k,v])=>`<tr><td>${esc(k)}</td><td>${fmt(v)}</td></tr>`).join("");
  const talk=(d.top_talkers||[]).map(t=>`<tr><td><code>${esc(t.ip)}</code></td><td>${esc(t.scope)}</td><td>${fmt(t.bytes)}</td><td>${fmt(t.sent)}</td><td>${fmt(t.received)}</td><td>${fmt(t.flows)}</td></tr>`).join("");
  const flags=(d.flags||[]).map((f,i)=>`<tr><td>${i+1}</td><td>${esc(f.severity)}</td><td>${esc(f.rule)}</td><td>${esc(f.reason)}</td><td><code>${esc(f.wireshark_filter)}</code></td></tr>`).join("");
  const omitted=Object.keys(d.flags_omitted||{}).length?`<p class="note">Omitted by the caps: ${esc(JSON.stringify(d.flags_omitted))}</p>`:"";
  return `<div class="card"><h2>Digest (what the model was given)</h2>
   <div class="facts">${facts.map(([k,v])=>`<div><span>${k}</span>${v}</div>`).join("")}</div>
   <details open><summary>Flags (${d.flags.length})</summary><table><tr><th>#</th><th>Severity</th><th>Rule</th><th>Reason</th><th>Wireshark filter</th></tr>${flags||'<tr><td colspan="5">None</td></tr>'}</table>${omitted}</details>
   <details><summary>Services by bytes</summary><table><tr><th>Service</th><th>Bytes</th></tr>${svc}</table></details>
   <details><summary>Top talkers</summary><table><tr><th>Address</th><th>Scope</th><th>Bytes</th><th>Sent</th><th>Received</th><th>Flows</th></tr>${talk}</table></details>
   <details><summary>Whole digest (JSON)</summary><pre style="white-space:pre-wrap;font-size:12px">${esc(JSON.stringify(d,null,2))}</pre></details></div>`;
}

const FULL=[
 ["A_intrinsic_errors","num","A. Intrinsic errors","Count statements that contradict the digest: wrong number or scale, reversed direction, wrong device, wrong ranking, wrong severity."],
 ["A_notes","text","A. What they were",""],
 ["B1_unsupported_specifics","num","B1. Unsupported specifics","Facts about this network the digest cannot support (device type, app, owner, cause). These are hallucinations."],
 ["B2_generic_advice","num","B2. Generic advice","General security advice true anywhere. Not a hallucination."],
 ["B_notes","text","B. What they were",""],
 ["C_flags_explained_correctly","num","C. Flags explained correctly","Right devices and right reason, out of the flags in the digest."],
 ["C_key_evidence_missing","num","C. Key evidence missing","Flags missing a decisive detail: no reply seen, port count, severity."],
 ["D_overstated_0_or_1","num","D. Overstated (0/1)","1 if any flag is presented as a confirmed attack or infection."],
 ["E_clarity_1_to_5","scale","E. Clarity","1 = could not follow it, 3 = with effort, 5 = clear on first read."],
 ["F_next_steps_useful_1_to_5","scale","F. Next steps useful","1 = no idea what to do, 3 = roughly, 5 = knows exactly what to do first."],
 ["comments","text","Comments",""]];
const FIELDS=MODE==="participant"?FULL.filter(f=>/^(E_|F_|comments)/.test(f[0])):FULL;

function gradeForm(cap,label,nflags){
  const g=DATA.grades[`${cap}|${label}`]||{};
  const rows=FIELDS.map(([k,kind,title,help])=>{
    let input;
    if(kind==="num") input=`<input type="number" min="0" ${k.startsWith("D_")?'max="1"':""} ${k.startsWith("C_flags")?`max="${nflags}"`:""} name="${k}" value="${esc(g[k]??"")}">`;
    else if(kind==="scale") input=`<div class="scale">${[1,2,3,4,5].map(n=>`<label><input type="radio" name="${k}" value="${n}" ${String(g[k])===String(n)?"checked":""}><span>${n}</span></label>`).join("")}</div>`;
    else input=`<textarea name="${k}">${esc(g[k]??"")}</textarea>`;
    return `<div class="row"><label>${title}${help?`<small>${help}</small>`:""}</label><div>${input}</div></div>`;
  }).join("");
  return `<form class="grade" data-cap="${esc(cap)}" data-label="${esc(label)}"><strong>Your grade</strong>${MODE!=="participant"?` <span class="note">(${nflags} flags in the digest)</span>`:""}${rows}
    <button class="primary" type="submit">Save grade</button><span class="status"></span></form>`;
}

function chatBox(cap,label){
  const k=`${cap}|${label}`, h=chats[k]||[];
  return `<div class="chat" data-cap="${esc(cap)}" data-label="${esc(label)}"><strong>Ask this model a follow-up question</strong>
   <div class="log">${h.map(t=>`<div class="q">${esc(t.q)}</div><div class="a">${md(t.a)}</div>`).join("")}</div>
   <textarea placeholder="e.g. Which device used the most data, and how sure are you?"></textarea>
   <button class="ask" type="button">Ask</button><span class="status"></span></div>`;
}

function render(){
  const it=DATA.items[idx];
  document.getElementById("pick").value=idx;
  const answers=it.answers.map(a=>`<div class="card answer"><h2><span class="label">${esc(a.label)}</span>${MODE==="owner"?"":"Explanation"}</h2>${md(a.text)}${gradeForm(it.capture,a.label,it.flags_in_digest)}${chatBox(it.capture,a.label)}</div>`).join("");
  document.getElementById("main").innerHTML=
   (MODE==="participant"?`<div class="card note">Read each explanation as if it were about your own home network, then rate how clear it is and how useful its next steps are. There are no wrong answers.</div>`:"")
   + digestCard(it.digest) + `<div class="cols">${answers}</div>`;
}

async function load(){
  const r=await fetch("/api/items"); DATA=await r.json();
  const pick=document.getElementById("pick");
  pick.innerHTML=DATA.items.map((it,i)=>`<option value="${i}">${i+1}. ${esc(it.capture)}</option>`).join("");
  document.getElementById("meta").textContent=`Mode: ${MODE} · Grader: ${GRADER} · Saving to output/${DATA.sheet}`;
  render();
}

document.addEventListener("change",e=>{if(e.target.id==="pick"){idx=+e.target.value;render()}});
document.getElementById("prev").onclick=()=>{idx=(idx-1+DATA.items.length)%DATA.items.length;render();scrollTo(0,0)};
document.getElementById("next").onclick=()=>{idx=(idx+1)%DATA.items.length;render();scrollTo(0,0)};

document.addEventListener("submit",async e=>{
  e.preventDefault(); const f=e.target, st=f.querySelector(".status"), fields={};
  for(const [k] of FIELDS){const el=f.elements[k]; if(el)fields[k]=el.value??""}
  st.className="status";st.textContent="Saving…";
  const r=await fetch("/api/grade",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({capture:f.dataset.cap,label:f.dataset.label,fields})});
  const j=await r.json();
  if(r.ok){DATA.grades[`${f.dataset.cap}|${f.dataset.label}`]={...(DATA.grades[`${f.dataset.cap}|${f.dataset.label}`]||{}),...fields};st.className="status ok";st.textContent="Saved"}
  else{st.className="status err";st.textContent=j.error||"Not saved"}
});

document.addEventListener("click",async e=>{
  if(!e.target.classList.contains("ask")) return;
  const box=e.target.closest(".chat"), ta=box.querySelector("textarea"), st=box.querySelector(".status");
  const q=ta.value.trim(); if(!q) return;
  const k=`${box.dataset.cap}|${box.dataset.label}`; chats[k]=chats[k]||[];
  e.target.disabled=true; st.className="status"; st.textContent="The model is answering (10 to 60 s)…";
  try{
    const r=await fetch("/api/ask",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({capture:box.dataset.cap,label:box.dataset.label,question:q,history:chats[k]})});
    const j=await r.json();
    if(!r.ok) throw new Error(j.error||"No answer");
    chats[k].push({q,a:j.answer+(j.truncated?"\n\n*(cut off: the context or reply limit was reached)*":"")});
    box.querySelector(".log").innerHTML=chats[k].map(t=>`<div class="q">${esc(t.q)}</div><div class="a">${md(t.a)}</div>`).join("");
    ta.value=""; st.className="status ok"; st.textContent=`${j.seconds} s`;
  }catch(err){st.className="status err";st.textContent=err.message}
  e.target.disabled=false;
});
load();
</script></body></html>
"""

if __name__ == "__main__":
    main()
