"""Build docs/index.html from data/results.json and data/controls.json (no API calls)."""
import html, json, os, subprocess, sys

R = json.load(open("data/results.json"))
CONTROLS = {c["id"]: c for c in json.load(open("data/controls.json"))}
REPO = "agent-incident-radar"
def e(t):
    # House rule: no em or en dashes in visible text.
    t = str(t).replace(" — ", ", ").replace("—", ", ").replace(" – ", ", ").replace("–", "-")
    return html.escape(t)

mapped = [m for m in R["mapped"] if m["checks_ok"]]
cnt = {k: sum(m["coverage"] == k for m in mapped) for k in ("covered", "partial", "gap")}
cats = {}
for t in R["triage"]:
    cats[t["category"]] = cats.get(t["category"], 0) + 1
CAT_LABEL = {"agent_action": "Agent took an action", "data_exposure": "Data or credentials exposed",
             "harmful_output": "Harmful or false output", "agent_misuse": "Attacker used an AI agent",
             "out_of_scope": "Out of scope", "declined": "Model declined", "error": "No result"}
COV_LABEL = {"covered": "Covered as written", "partial": "Opening in the wording", "gap": "Gap"}
in_scope = len(R["mapped"])
total = R["counts"]["incidents"]
cost = sum(R["api_cost_usd"].values())
props = [p for p in R["proposals"] if p["checks_ok"]]
backs = {}
for k, p in enumerate(props):
    for i in p["incident_ids"]:
        backs.setdefault(i, []).append(k)
def group(m):
    return "covered" if m["coverage"] == "covered" else "prop" if m["incident_id"] in backs else "open"
grp = {g: sum(group(m) == g for m in mapped) for g in ("prop", "open", "covered")}
GRP_LABEL = {"prop": "Backs a draft change", "open": "Other opening", "covered": "Covered as written"}

# ---------------------------------------------------------------- funnel (signature visual 1 is the requirement bars)

def funnel():
    W, H = 640, 150
    rows = [("Added to the AI Incident Database", total), ("Involve an AI agent or AI product", in_scope),
            (f"Back one of {len(props)} draft changes", grp["prop"])]
    out = [f'<svg class="funnel" viewBox="0 0 {W} {H}" role="img" aria-label="From {total} incidents to {in_scope} in scope to {grp['prop']} behind a draft change">']
    for k, (label, n) in enumerate(rows):
        y = 8 + k * 48
        w = max(4, round((W - 330) * n / total))
        out.append(f'<rect x="0" y="{y}" width="{w}" height="30" rx="6" class="{"f0" if k == 0 else "f1" if k == 1 else "f2"}"/>'
                   f'<text x="{w + 12}" y="{y + 20}" class="fn">{n}</text>'
                   f'<text x="{w + 52}" y="{y + 20}" class="fl">{e(label)}</text>')
    out.append("</svg>")
    return "".join(out)

def req_bars():
    hits = {}
    for m in mapped:
        for x in m["mappings"]:
            h = hits.setdefault(x["id"], {"direct": 0, "partial": 0, "inc": []})
            h[x["fit"]] += 1
            h["inc"].append(m["incident_id"])
    top = sorted(hits.items(), key=lambda kv: -(kv[1]["direct"] + kv[1]["partial"]))[:12]
    mx = max(h["direct"] + h["partial"] for _, h in top) if top else 1
    W, rowh = 640, 30
    H = rowh * len(top) + 8
    out = [f'<svg class="bars" viewBox="0 0 {W} {H}" role="img" aria-label="Requirements most often mapped to this quarter\'s incidents">']
    for k, (rid, h) in enumerate(top):
        y = 4 + k * rowh
        scale = (W - 330) / mx
        wd, wp = h["direct"] * scale, h["partial"] * scale
        t = CONTROLS[rid]["title"]
        out.append(f'<text x="0" y="{y + 18}" class="bid">{rid}</text>'
                   f'<text x="44" y="{y + 18}" class="bt">{e(t[:34] + ("..." if len(t) > 34 else ""))}</text>'
                   f'<rect x="290" y="{y + 6}" width="{wd:.1f}" height="16" rx="3" class="bd"/>'
                   f'<rect x="{290 + wd:.1f}" y="{y + 6}" width="{wp:.1f}" height="16" rx="3" class="bp"/>'
                   f'<text x="{296 + wd + wp:.1f}" y="{y + 18}" class="bn">{h["direct"] + h["partial"]}</text>')
    out.append("</svg>")
    return "".join(out)

# ---------------------------------------------------------------- tiles and details

def tile(m):
    g = group(m)
    return (f'<button type="button" class="tile {g}" data-cov="{g}" data-id="{m["incident_id"]}" '
            f'aria-label="Incident {m["incident_id"]}: {e(GRP_LABEL[g])}">'
            f'<span class="tid">#{m["incident_id"]}</span><span class="tt">{e(m["failure_mode"])}</span>'
            f'<span class="tr">{" ".join(x["id"] for x in m["mappings"][:4])}</span></button>')

def detail(m):
    maps = "".join(
        f'<li><b>{x["id"]}</b> {e(CONTROLS[x["id"]]["title"])} <span class="tag">{x["fit"]}</span>'
        f'<div class="q"><span>Standard</span> "{e(x["control_quote"])}"</div>'
        f'<div class="q"><span>Incident</span> "{e(x["incident_quote"])}"</div>'
        f'<div class="ch">{e(x["why"])}</div></li>' for x in m["mappings"])
    gap = (f'<h4>What the standard does not ask for</h4><p>{e(m["gap"])}</p>'
           f'<h4>Suggested change (draft)</h4><p>{e(m["suggested_change"])}</p>') if m["coverage"] != "covered" else ""
    reps = "".join(f'<li><a href="{e(r["url"])}" rel="noopener">{e(r["title"])}</a> <span class="ch">{e(r["source"])}, {e(r["published"])}</span></li>'
                   for r in m["reports"])
    return (f'<article class="det" id="inc-{m["incident_id"]}" data-id="{m["incident_id"]}" hidden>'
            f'<div class="dhead"><span class="badge {m["coverage"]}">{COV_LABEL[m["coverage"]]}</span>'
            f'<span class="n">AIID #{m["incident_id"]}, added {m["added"]}</span>'
            f'<span class="tag">{e(CAT_LABEL.get(m["category"], m["category"]))}</span>'
            f'{"".join(f"<a class=tag href=#prop-{k + 1}>draft change {k + 1}</a>" for k in backs.get(m["incident_id"], []))}'
            f'<span class="tag">control holder: {m["holder"]}</span><span class="tag">principle: {e(m.get("principle", ""))}</span></div>'
            f'<h3>{e(m["title"])}</h3><p>{e(m["summary"])}</p><h4>Requirements it maps to</h4><ul class="maps">{maps}</ul>{gap}'
            f'<h4>Reports</h4><ul class="reps">{reps}</ul>'
            f'<p class="ch"><a href="https://incidentdatabase.ai/cite/{m["incident_id"]}/" rel="noopener">Incident page on AIID</a></p></article>')

def proposal(k, p):
    inc = " ".join(f'<a href="#inc-{i}" class="n jump" data-id="{i}">#{i}</a>' for i in p["incident_ids"])
    return (f'<article class="pcard" id="prop-{k + 1}" data-k="{k}"><div class="phead"><h3>{k + 1}. {e(p["title"])}</h3>'
            f'<div class="seg dec" role="radiogroup" aria-label="Decision on proposal {k + 1}">'
            f'<button type="button" role="radio" aria-checked="true" data-d="open">Open</button>'
            f'<button type="button" role="radio" aria-checked="false" data-d="accept">Accept</button>'
            f'<button type="button" role="radio" aria-checked="false" data-d="reject">Reject</button></div></div>'
            f'<p class="meta"><span class="tag">{e(p["change_type"])}</span> <span class="tag">next to {" ".join(p["affected_ids"])}</span>'
            f' <span class="tag">holder: {p["holder"]}</span></p><p class="ch">Incidents: {inc}</p>'
            f'<p>{e(p["rationale"])}</p><div class="draft"><span>Draft wording</span>{e(p["draft_text"])}</div>'
            f'<p class="ch"><b>Evidence an auditor could ask for:</b> {e(p["evidence_example"])}</p></article>')

set_aside = "".join(f'<tr><td class="n">{t["incident_id"]}</td><td class="tx">{e(t["title"])}</td><td>{e(CAT_LABEL.get(t["category"], t["category"]))}</td><td class="ch">{e(t.get("reason") or "The model declined to classify it, and it was left out of mapping.")}</td></tr>'
                    for t in sorted(R["triage"], key=lambda t: (t["category"] == "out_of_scope", t["incident_id"])) if t["category"] in ("out_of_scope", "agent_misuse", "declined"))
left_out = sum(cats.get(c, 0) for c in ("agent_misuse", "declined"))
n_aside = left_out + cats.get("out_of_scope", 0)
cat_line = ", ".join(f'{cats.get(c, 0)} {CAT_LABEL[c].lower()}' for c in ("agent_action", "data_exposure", "harmful_output"))

page = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Agent incident radar</title>
<meta name="description" content="{in_scope} of {total} incidents added to the AI Incident Database from September to November 2026 involve deployed AI agents or AI products; {grp['prop']} of them back {len(props)} draft changes to AIUC-1.">
<style>{open(os.path.join(os.path.dirname(__file__), "demo_base.css")).read()}</style></head><body><main>
<div class="head">
<h1>Agent incident radar</h1>
<p class="lead">It reads every incident added to the AI Incident Database over one quarter, keeps the ones that involve an AI agent or AI product, and maps each to AIUC-1 requirements with a quote from both sides. Where the standard only partly covers a failure, it drafts a proposed change for the next quarterly release, and a person accepts or rejects each one.</p>
</div>

<section class="verdict board" aria-labelledby="board-h">
  <div class="vhead"><h2 id="board-h">{in_scope} incidents with deployed AI agents, September to November 2026</h2>
  <p><b>{grp['prop']}</b> back one of <b>{len(props)}</b> draft changes, <b>{grp['open']}</b> show another opening, <b>{grp['covered']}</b> are covered as written</p></div>
  <div class="bar" aria-hidden="true">
    <span class="gap" style="flex:{grp['prop']}"></span><span class="partial" style="flex:{grp['open']}"></span><span class="covered" style="flex:{grp['covered']}"></span>
  </div>
  <div class="bpad">
  <div class="seg" id="covseg" role="radiogroup" aria-label="Show incidents">
    <button type="button" role="radio" aria-checked="true" data-t="all">All&nbsp; <span>{len(mapped)}</span></button>
    <button type="button" role="radio" aria-checked="false" data-t="prop">Backs a draft change&nbsp; <span>{grp['prop']}</span></button>
    <button type="button" role="radio" aria-checked="false" data-t="open">Other opening&nbsp; <span>{grp['open']}</span></button>
    <button type="button" role="radio" aria-checked="false" data-t="covered">Covered as written&nbsp; <span>{grp['covered']}</span></button>
  </div>
  <div class="tiles">{"".join(tile(m) for m in mapped)}</div>
  <div class="details"><p class="pick" id="pick">Select an incident to read its mapping.</p>{"".join(detail(m) for m in mapped)}</div>
  </div>
  <div class="legend"><span><i class="gap"></i>Backs a draft change below</span><span><i class="partial"></i>A requirement applies, but its wording leaves an opening</span><span><i class="covered"></i>Covered: a requirement, met as written, would have prevented or contained it</span><span>Each tile is one incident. Select one to read its mapping.</span></div>
</section>

<div class="layout">
<div class="content">
  <h2 id="why">Why it matters</h2>
  <p class="point">AIUC-1 changes every quarter, and its own tenets say it updates in response to real-world incidents. Public incident reports arrive every week. This reads one quarter of them against the current requirements, so the team starts the next release from a short list of specific openings, each tied to the incidents behind it, instead of from a pile of news.</p>

  <p class="point">The standard's own public incident sample lists 50 incidents, the newest from July 2026. The {in_scope} here all reached the AI Incident Database after September 1, 2026, and each carries the principle it falls under, in the same form, so they can extend that sample.</p>

  <h2 id="flow">From {total} incidents to {len(props)} draft changes</h2>
  {funnel()}
  <p class="note">In scope: {cat_line}. Left out: {left_out} where an attacker ran the AI agent ({cats.get('declined', 0)} of them the model declined to classify), since no certified deployer was involved, and {cats.get('out_of_scope', 0)} deepfakes, surveillance tools, vehicles and robots, or people's own chats with a consumer chatbot, which this standard does not certify.</p>

  <h2 id="reqs">Which requirements the quarter leans on</h2>
  {req_bars()}
  <p class="note"><span class="sw bd"></span>direct fit <span class="sw bp"></span>partial fit. Count of incidents mapped to each requirement, top 12.</p>

  <h2 id="proposals">Proposed changes for the January 15, 2027 release</h2>
  <p class="note">Drafts only. Each one names the incidents behind it; nothing changes until a person accepts it. <b id="tally">0 accepted, 0 rejected, {len(props)} open.</b></p>
  {"".join(proposal(k, p) for k, p in enumerate(props))}

  <h2 id="aside">What was set aside</h2>
  <details><summary>{n_aside} incidents left out, with the reason for each</summary>
  <div class="scroll"><table class="t"><thead><tr><th>#</th><th>Incident</th><th>Category</th><th>Reason</th></tr></thead><tbody>{set_aside}</tbody></table></div></details>

  <h2 id="checks">Checks</h2>
  <p class="note">Every quote is checked in code against the source text before it is shown: the requirement quote must appear in that requirement, and the incident quote must appear in the incident or its reports. Mapped IDs must be active requirements, and every proposal may only cite incidents from the partly covered and gap lists. {R['counts']['check_failures']} of {in_scope} mappings failed a check and are left off this page.</p>
</div>

<aside class="side" aria-label="About this build">
  <nav aria-label="On this page"><a href="#board-h">The quarter's incidents</a><a href="#why">Why it matters</a><a href="#flow">From {total} to {len(props)}</a><a href="#reqs">Requirements</a><a href="#proposals">Proposed changes</a><a href="#aside">Set aside</a><a href="#checks">Checks</a></nav>
  <div><h3>Data</h3><p>Incidents: AI Incident Database weekly snapshot of November 30, 2026 (CC BY-SA 4.0), every incident first reported to it from September 1 to November 30, 2026. Requirements: the public AIUC-1 standard at standard.aiuc-1.com, quoted briefly, with its October 15, 2026 changelog. Mappings and drafts: Claude Opus 5.5. Nothing is synthetic, and this is not affiliated with AIUC.</p></div>
  <div><h3>Run it yourself</h3><p>Python 3.12. Replays the recorded model outputs with no API calls.</p><pre>pip install -r requirements.txt
python scripts/fetch_standard.py
python scripts/fetch_incidents.py
python scripts/parse_standard.py
python scripts/radar.py --replay</pre><p>Live run cost: ${cost:.2f} in API calls.</p></div>
  <div><a class="pill" href="https://github.com/pg2342-hub/{REPO}">Code on GitHub</a></div>
</aside>
</div>
</main>
<script>
const tiles=[...document.querySelectorAll('.tile')], dets=[...document.querySelectorAll('.det')];
function show(id){{dets.forEach(d=>d.hidden=d.dataset.id!==String(id));tiles.forEach(t=>t.classList.toggle('lit',t.dataset.id===String(id)));document.getElementById('pick').hidden=true;}}
tiles.forEach(t=>t.addEventListener('click',()=>show(t.dataset.id)));
document.querySelectorAll('.jump').forEach(a=>a.addEventListener('click',ev=>{{ev.preventDefault();const s=document.querySelector('#covseg [data-t=all]');s.click();show(a.dataset.id);document.getElementById('board-h').scrollIntoView({{behavior:'smooth'}});}}));
const seg=[...document.querySelectorAll('#covseg button')];
seg.forEach(b=>b.addEventListener('click',()=>{{seg.forEach(x=>x.setAttribute('aria-checked',String(x===b)));const t=b.dataset.t;tiles.forEach(x=>x.hidden=!(t==='all'||x.dataset.cov===t));}}));
function tally(){{const d=[...document.querySelectorAll('.dec [aria-checked=true]')].map(b=>b.dataset.d);const a=d.filter(x=>x==='accept').length,r=d.filter(x=>x==='reject').length;document.getElementById('tally').textContent=a+' accepted, '+r+' rejected, '+(d.length-a-r)+' open.';}}
document.querySelectorAll('.dec').forEach(g=>{{const bs=[...g.querySelectorAll('button')];bs.forEach(b=>b.addEventListener('click',()=>{{bs.forEach(x=>x.setAttribute('aria-checked',String(x===b)));g.closest('.pcard').dataset.d=b.dataset.d;tally();}}));}});
const first=tiles.find(t=>t.dataset.cov==='prop')||tiles[0]; if(first) show(first.dataset.id);
</script></body></html>"""

os.makedirs("docs", exist_ok=True)
open("docs/index.html", "w").write(page)
open("docs/.nojekyll", "w").write("")
subprocess.run([sys.executable, "scripts/demo_chrome.py", "docs/index.html", "--repo", REPO], check=True)
print("wrote docs/index.html")
