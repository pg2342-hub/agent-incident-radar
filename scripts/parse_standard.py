"""Turn the public AIUC-1 full text into a compact list of requirements.

Writes data/work/controls_full.json (statement, control activities, evidence, used in the
prompt at run time; not committed) and data/controls.json (id, title, statement, link).
"""
import json, re

DOMAINS = {"A": "Data & Privacy", "B": "Security", "C": "Safety", "D": "Reliability",
           "E": "Accountability", "F": "Society"}
text = open("data/work/standard/llms-full.txt").read()
parts = re.split(r"(?m)^# ([A-F]\d{3}): (.+)$", text)
seen = {}
for i in range(1, len(parts), 3):
    rid, title, body = parts[i], parts[i + 1].strip(), parts[i + 2]
    body = body.split("37.782274")[0]  # drop the site footer
    src = re.search(r"Source: (\S+)", body)
    lines = [l.strip() for l in body.splitlines()]
    after = body.split(src.group(0), 1)[1].strip() if src else body
    statement = after.split("\n\n")[0].strip()
    def field(name):
        m = re.search(rf"(?m)^{name}\n(.+)$", body)
        return m.group(1).strip() if m else ""
    acts = re.findall(r"\*\*(.+?)\*\*", body)
    evidence = [re.sub(r"\s+", " ", l)[:160] for l in lines if re.match(rf"{rid}\.\d+ ", l)]
    retired = "[Retired]" in title or "Retired" in statement[:40]
    seen[rid] = {
        "id": rid, "domain": DOMAINS[rid[0]], "title": title.replace("[Retired] ", ""),
        "retired": retired, "application": field("Application"), "frequency": field("Frequency"),
        "type": field("Type"), "statement": statement, "url": src.group(1) if src else "",
        "control_activities": acts, "evidence": evidence,
    }
controls = [seen[k] for k in sorted(seen)]
json.dump(controls, open("data/work/controls_full.json", "w"), indent=1)
public = [{k: c[k] for k in ("id", "domain", "title", "retired", "application", "statement", "url")}
          for c in controls]
json.dump(public, open("data/controls.json", "w"), indent=1)
print(len(controls), "requirements;", sum(not c["retired"] for c in controls), "active")
