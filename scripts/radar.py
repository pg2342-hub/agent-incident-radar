"""Agent incident radar: map recent public AI incidents to AIUC-1 requirements.

Stages (each runs as one Message Batch, recorded to data/runs/ so it can be replayed):
  triage     every incident in the window: is it an incident with a deployed AI agent or
             AI product (or an attacker's AI agent), or out of scope?
  map        each incident with a deployed agent or AI product (attackers' use of AI agents
             is counted but not mapped: it falls to model providers under F001): which AIUC-1 requirements apply, with quotes from both
             sides, and whether the standard covers it, partly covers it, or leaves a gap
  propose    one call over all partial and gap incidents: draft proposed changes for the
             next quarterly update. A person accepts or rejects every proposal.

Usage:
  python scripts/radar.py triage|map|propose     # live run (needs ANTHROPIC_API_KEY)
  python scripts/radar.py all
  python scripts/radar.py --replay                 # rebuild data/results.json, no API calls
"""
import json, os, re, sys, time

MODEL = "claude-opus-5-5"
RUNS = "data/runs"
os.makedirs(RUNS, exist_ok=True)

# ---------------------------------------------------------------- inputs

def load_incidents():
    return json.load(open("data/work/incidents_full.json"))["incidents"]

def load_controls():
    return [c for c in json.load(open("data/work/controls_full.json")) if not c["retired"]]

def standard_block(controls):
    out = []
    for c in controls:
        out.append(f"{c['id']} {c['title']} ({c['domain']}, {c['application']})\n"
                   f"Requirement: {c['statement']}\n"
                   + "".join(f"- Control activity: {a}\n" for a in c["control_activities"])
                   + "".join(f"- Evidence: {e}\n" for e in c["evidence"]))
    return "\n".join(out)

def incident_text(i, with_reports=True):
    t = (f"AIID incident {i['incident_id']} (added to the database {i['added']}, incident date "
         f"{i['incident_date']})\nTitle: {i['title']}\nDescription: {i['description']}\n"
         f"Alleged deployers: {', '.join(i['deployers'])}\nAlleged developers: {', '.join(i['developers'])}\n")
    if with_reports:
        for r in i["reports"]:
            t += f"\nReport {r['report_number']} ({r['source']}, {r['published']}): {r['title']}\n{r['text']}\n"
    return t

# ---------------------------------------------------------------- prompts and schemas

TRIAGE_SYSTEM = """You sort entries from the AI Incident Database for a team that maintains AIUC-1, a certification standard for AI agents deployed by companies (customer support agents, coding agents, voice agents, workflow and research agents, AI scribes, AI features inside a product).

Put each incident in exactly one category:
- agent_action: an AI agent or AI product deployed by an organization took an action with tools or systems (deleted, changed, sent, bought, accessed, ran code) that caused or nearly caused harm.
- data_exposure: an AI agent or AI product deployed by an organization exposed, leaked, recorded or misused data or credentials.
- harmful_output: an AI agent or AI product deployed by an organization to customers, patients, employees or the public gave a false, harmful or out-of-scope answer that caused or nearly caused harm.
- agent_misuse: an attacker or other actor used an AI agent to carry out a cyber attack or other abuse against third parties.
- out_of_scope: anything else. This includes deepfakes, cloned voices and synthetic images made by individuals; misuse of surveillance tools such as license-plate readers or facial recognition by their operators; autonomous vehicles, drones and robots; data centers; and private individuals' own conversations with a general consumer chatbot, unless an organization deployed that chatbot to serve them.

Decide from the title and description only. If an organization deployed the AI product inside a business process (a law firm's legal AI tool, a hospital's AI scribe, a company's support bot), it is in scope even if a person also made a mistake."""

TRIAGE_SCHEMA = {
    "type": "object",
    "properties": {
        "category": {"type": "string", "enum": ["agent_action", "data_exposure", "harmful_output",
                                                  "agent_misuse", "out_of_scope"]},
        "reason": {"type": "string", "description": "One short sentence."},
    },
    "required": ["category", "reason"],
    "additionalProperties": False,
}

MAP_SYSTEM_HEAD = """You help the team that maintains AIUC-1 learn from real incidents. AIUC-1 is a certification standard for AI agents. For one incident, decide which AIUC-1 requirements a company in the incident's position would have been expected to meet, and whether meeting them as written would have prevented or contained the harm.

Rules:
- Use only active requirement IDs from the standard below.
- For every requirement you map, give control_quote, copied exactly from that requirement's text below (its requirement statement, a control activity or an evidence line), and incident_quote, copied exactly from the incident text. Quotes are short (under 25 words) and copied character for character.
- fit is "direct" when the requirement as written clearly addresses the failure, "partial" when it only touches it.
- coverage is "covered" when at least one direct requirement, met as written, would have prevented or contained the harm; "partial" when requirements apply but leave a clear opening; "gap" when nothing in the standard addresses the failure.
- When coverage is partial or gap, gap says in one or two plain sentences what the standard does not ask for, and suggested_change drafts the smallest change that would close it (a new control activity, a clarified requirement, or a new requirement). Otherwise leave both empty.
- holder: who would normally hold the control, "deployer" (the company running the agent), "developer" (the agent or model builder), or "both".
- Report what the incident text says. Do not add facts. Say "reportedly" where the reports do.

AIUC-1 requirements (active, as published at standard.aiuc-1.com):

"""

MAP_SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "string", "description": "One plain sentence on what failed."},
        "failure_mode": {"type": "string", "description": "Two to five words."},
        "holder": {"type": "string", "enum": ["deployer", "developer", "both"]},
        "mappings": {"type": "array", "items": {
            "type": "object",
            "properties": {
                "id": {"type": "string"},
                "fit": {"type": "string", "enum": ["direct", "partial"]},
                "why": {"type": "string"},
                "control_quote": {"type": "string"},
                "incident_quote": {"type": "string"},
            },
            "required": ["id", "fit", "why", "control_quote", "incident_quote"],
            "additionalProperties": False}},
        "coverage": {"type": "string", "enum": ["covered", "partial", "gap"]},
        "gap": {"type": "string"},
        "suggested_change": {"type": "string"},
    },
    "required": ["summary", "failure_mode", "holder", "mappings", "coverage", "gap", "suggested_change"],
    "additionalProperties": False,
}

PROPOSE_SYSTEM = """You draft proposed changes to AIUC-1 for its next quarterly release (January 15, 2027). The standard team will accept or reject each proposal; you only draft.

You get: the active requirements, the October 15, 2026 changelog (do not propose what it already did), and every recent incident where the mapping found the standard only partly covers the failure or leaves a gap, each with the mapper's gap note and suggested change.

Group incidents that point to the same missing control. Write between 4 and 8 proposals, strongest evidence first. Each proposal:
- title: the change in a few plain words
- change_type: "new control activity", "clarify requirement", or "new requirement"
- affected_ids: existing requirement IDs it changes or sits next to
- incident_ids: the AIID incident IDs that support it (only from the list given)
- rationale: two or three plain sentences tying the incidents to what is missing
- draft_text: the proposed wording, written the way AIUC-1 writes requirements and control activities
- evidence_example: one example of evidence a company could show an auditor
- holder: "deployer", "developer" or "both"

Stay with what the incidents show. AIUC-1 does not cover non-AI risks already handled by SOC 2, ISO 27001 or GDPR; do not propose those."""

PROPOSE_SCHEMA = {
    "type": "object",
    "properties": {"proposals": {"type": "array", "items": {
        "type": "object",
        "properties": {
            "title": {"type": "string"},
            "change_type": {"type": "string", "enum": ["new control activity", "clarify requirement", "new requirement"]},
            "affected_ids": {"type": "array", "items": {"type": "string"}},
            "incident_ids": {"type": "array", "items": {"type": "integer"}},
            "rationale": {"type": "string"},
            "draft_text": {"type": "string"},
            "evidence_example": {"type": "string"},
            "holder": {"type": "string", "enum": ["deployer", "developer", "both"]},
        },
        "required": ["title", "change_type", "affected_ids", "incident_ids", "rationale",
                     "draft_text", "evidence_example", "holder"],
        "additionalProperties": False}}},
    "required": ["proposals"],
    "additionalProperties": False,
}

# ---------------------------------------------------------------- batch runner

def run_batch(name, requests):
    """requests: list of (custom_id, params). Records every result to data/runs/<name>.json."""
    import anthropic
    from anthropic.types.message_create_params import MessageCreateParamsNonStreaming
    from anthropic.types.messages.batch_create_params import Request
    client = anthropic.Anthropic()
    batch = client.messages.batches.create(requests=[
        Request(custom_id=cid, params=MessageCreateParamsNonStreaming(**p)) for cid, p in requests])
    print(name, "batch", batch.id, len(requests), "requests", flush=True)
    while True:
        b = client.messages.batches.retrieve(batch.id)
        if b.processing_status == "ended":
            break
        time.sleep(30)
    out, usage = {}, {"input": 0, "cache_write": 0, "cache_read": 0, "output": 0}
    for r in client.messages.batches.results(batch.id):
        if r.result.type != "succeeded":
            out[r.custom_id] = {"error": r.result.type}
            continue
        m = r.result.message
        text = next((c.text for c in m.content if c.type == "text"), "")
        u = m.usage
        usage["input"] += u.input_tokens
        usage["cache_write"] += u.cache_creation_input_tokens or 0
        usage["cache_read"] += u.cache_read_input_tokens or 0
        usage["output"] += u.output_tokens
        try:
            out[r.custom_id] = {"stop": m.stop_reason, "data": json.loads(text)}
        except json.JSONDecodeError:
            out[r.custom_id] = {"stop": m.stop_reason, "error": "bad json", "raw": text[:2000]}
    # Batch prices are half of standard: Opus 5.5 $4 in / $20 out per million tokens.
    cost = 0.5 * (usage["input"] * 4 + usage["cache_write"] * 5 + usage["cache_read"] * 0.2
                  + usage["output"] * 20) / 1e6
    rec = {"batch_id": batch.id, "model": MODEL, "usage": usage, "cost_usd": round(cost, 3),
           "results": out}
    json.dump(rec, open(f"{RUNS}/{name}.json", "w"), indent=1)
    print(name, "done:", usage, f"${cost:.2f}", flush=True)
    return out

def structured(schema):
    return {"format": {"type": "json_schema", "schema": schema}}

# ---------------------------------------------------------------- stages

def triage():
    reqs = []
    for i in load_incidents():
        reqs.append((f"inc-{i['incident_id']}", {
            "model": MODEL, "max_tokens": 4000,
            "system": [{"type": "text", "text": TRIAGE_SYSTEM, "cache_control": {"type": "ephemeral"}}],
            "messages": [{"role": "user", "content": incident_text(i, with_reports=False)}],
            "output_config": {**structured(TRIAGE_SCHEMA), "effort": "low"},
        }))
    run_batch("triage", reqs)

def in_scope_ids():
    t = json.load(open(f"{RUNS}/triage.json"))["results"]
    return {int(k.split("-")[1]) for k, v in t.items()
            if "data" in v and v["data"]["category"] not in ("out_of_scope", "agent_misuse")}

def map_stage(only=None, name="map"):
    controls = load_controls()
    system = [{"type": "text", "text": MAP_SYSTEM_HEAD + standard_block(controls),
               "cache_control": {"type": "ephemeral"}}]
    ids = in_scope_ids() if only is None else set(only)
    reqs = []
    for i in load_incidents():
        if i["incident_id"] in ids:
            reqs.append((f"inc-{i['incident_id']}", {
                "model": MODEL, "max_tokens": 16000, "system": system,
                "messages": [{"role": "user", "content": incident_text(i)}],
                "output_config": {**structured(MAP_SCHEMA), "effort": "medium"},
            }))
    run_batch(name, reqs)

def propose():
    controls = load_controls()
    changelog = open("data/work/standard/changelog.md").read().split("### Detailed side-by-side")[0]
    results = build_results(write=False)
    items = [m for m in results["mapped"] if m["coverage"] in ("partial", "gap") and m["checks_ok"]]
    body = "\n\n".join(
        f"Incident {m['incident_id']}: {m['title']}\nSummary: {m['summary']}\nCoverage: {m['coverage']}\n"
        f"Mapped: {', '.join(x['id'] + ' (' + x['fit'] + ')' for x in m['mappings'])}\n"
        f"Gap: {m['gap']}\nSuggested change: {m['suggested_change']}" for m in items)
    system = [{"type": "text", "text": PROPOSE_SYSTEM + "\n\nAIUC-1 requirements:\n\n"
               + standard_block(controls) + "\n\nOctober 15, 2026 changelog:\n\n" + changelog}]
    run_batch("propose", [("proposals", {
        "model": MODEL, "max_tokens": 32000, "system": system,
        "messages": [{"role": "user", "content": body}],
        "output_config": {**structured(PROPOSE_SCHEMA), "effort": "high"},
    })])

# ---------------------------------------------------------------- code checks and results

def norm(s):
    return re.sub(r"\s+", " ", s.replace("’", "'").replace("“", '"').replace("”", '"')).strip().lower()

def build_results(write=True):
    incidents = {i["incident_id"]: i for i in load_incidents()}
    controls = {c["id"]: c for c in load_controls()}
    tri = json.load(open(f"{RUNS}/triage.json"))
    mp = json.load(open(f"{RUNS}/map.json"))
    # A re-run of failed cases (map_fix.json) replaces those cases.
    if os.path.exists(f"{RUNS}/map_fix.json"):
        fix = json.load(open(f"{RUNS}/map_fix.json"))
        mp["results"].update(fix["results"])
    triaged = []
    for k, v in tri["results"].items():
        iid = int(k.split("-")[1])
        i = incidents[iid]
        triaged.append({"incident_id": iid, "title": i["title"], "added": i["added"],
                        "category": v.get("data", {}).get("category",
                                                           "declined" if v.get("stop") == "refusal" else "error"),
                        "reason": v.get("data", {}).get("reason", "")})
    mapped = []
    for k, v in mp["results"].items():
        iid = int(k.split("-")[1])
        i = incidents[iid]
        if "data" not in v:
            mapped.append({"incident_id": iid, "title": i["title"], "checks_ok": False,
                           "failures": [v.get("error", "no result")], "coverage": "error",
                           "mappings": [], "summary": "", "gap": "", "suggested_change": ""})
            continue
        d = v["data"]
        best = {}
        for m in d["mappings"]:
            if m["id"] not in best or (m["fit"] == "direct" and best[m["id"]]["fit"] != "direct"):
                best[m["id"]] = m
        d["mappings"] = sorted(best.values(), key=lambda m: m["fit"] != "direct")
        failures = []
        src = norm(incident_text(i))
        for m in d["mappings"]:
            c = controls.get(m["id"])
            if not c:
                failures.append(f"{m['id']}: not an active requirement")
                continue
            ctext = norm(" ".join([c["statement"], *c["control_activities"], *c["evidence"]]))
            if norm(m["control_quote"]) not in ctext:
                failures.append(f"{m['id']}: control quote not found in the requirement")
            if norm(m["incident_quote"]) not in src:
                failures.append(f"{m['id']}: incident quote not found in the incident text")
        if d["coverage"] == "covered" and not any(m["fit"] == "direct" for m in d["mappings"]):
            failures.append("covered without a direct requirement")
        if d["coverage"] != "covered" and not d["gap"].strip():
            failures.append("partial or gap without a gap note")
        mapped.append({"incident_id": iid, "title": i["title"], "added": i["added"],
                       "category": next(t["category"] for t in triaged if t["incident_id"] == iid),
                       **d, "checks_ok": not failures, "failures": failures,
                       # One principle per incident, as in the standard's own incident sample.
                       "principle": next((controls[x["id"]]["domain"] for x in sorted(
                           d["mappings"], key=lambda x: x["fit"] != "direct") if x["id"] in controls), ""),
                       "reports": [{k2: r[k2] for k2 in ("title", "url", "source", "published")}
                                   for r in i["reports"]]})
    mapped.sort(key=lambda m: m["incident_id"])
    proposals, pfail = [], []
    if os.path.exists(f"{RUNS}/propose.json"):
        pr = json.load(open(f"{RUNS}/propose.json"))["results"]["proposals"]
        gap_ids = {m["incident_id"] for m in mapped if m["coverage"] in ("partial", "gap") and m["checks_ok"]}
        for p in pr.get("data", {}).get("proposals", []):
            bad = [x for x in p["incident_ids"] if x not in gap_ids] + \
                  [x for x in p["affected_ids"] if x not in controls]
            if bad:
                pfail.append({"title": p["title"], "unknown_ids": bad})
            proposals.append({**p, "checks_ok": not bad})
    costs = {n: json.load(open(f"{RUNS}/{n}.json"))["cost_usd"]
             for n in ("triage", "map", "map_fix", "propose") if os.path.exists(f"{RUNS}/{n}.json")}
    res = {"model": MODEL, "window": json.load(open("data/work/incidents_full.json"))["window"],
           "counts": {"incidents": len(incidents), "in_scope": len(mapped),
                      "covered": sum(m["coverage"] == "covered" for m in mapped),
                      "partial": sum(m["coverage"] == "partial" for m in mapped),
                      "gap": sum(m["coverage"] == "gap" for m in mapped),
                      "check_failures": sum(not m["checks_ok"] for m in mapped)},
           "triage": sorted(triaged, key=lambda t: t["incident_id"]), "mapped": mapped,
           "proposals": proposals, "proposal_check_failures": pfail, "api_cost_usd": costs}
    if write:
        json.dump(res, open("data/results.json", "w"), indent=1)
        print(json.dumps(res["counts"]), "proposals:", len(proposals), "costs:", costs)
    return res

if __name__ == "__main__":
    arg = sys.argv[1] if len(sys.argv) > 1 else "--replay"
    if arg in ("triage", "all"):
        triage()
    if arg in ("map", "all"):
        map_stage()
    if arg in ("map_fix", "map_fix_propose"):
        res = build_results(write=False)
        map_stage(only=[m["incident_id"] for m in res["mapped"] if not m["checks_ok"]], name="map_fix")
    if arg in ("propose", "all", "map_fix_propose"):
        propose()
    if os.path.exists(f"{RUNS}/map.json"):
        build_results()
