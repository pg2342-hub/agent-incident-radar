"""Download the AI Incident Database weekly snapshot and keep incidents added in the window.

Source: https://incidentdatabase.ai/research/snapshots/ (public, weekly, CC BY-SA).
An incident is "added in the window" when its earliest linked report was submitted to
AIID between WINDOW_START and WINDOW_END (incident dates themselves can be years old).
"""
import csv, io, json, os, sys, tarfile, requests

SNAPSHOT = os.environ.get("AIID_SNAPSHOT",
    "https://pub-72b2b2fc36ec423189843747af98f80e.r2.dev/backup-20261130100751.tar.bz2")
WINDOW_START, WINDOW_END = "2026-09-01", "2026-11-30"
os.makedirs("data/work", exist_ok=True)
csv.field_size_limit(sys.maxsize)

r = requests.get(SNAPSHOT, timeout=600)
r.raise_for_status()
tf = tarfile.open(fileobj=io.BytesIO(r.content), mode="r:bz2")

def read_csv(name):
    m = next(m for m in tf.getmembers() if m.name.endswith("/" + name))
    return list(csv.DictReader(io.StringIO(tf.extractfile(m).read().decode("utf-8", "replace"))))

incidents, reports = read_csv("incidents.csv"), read_csv("reports.csv")
rep = {r["report_number"]: r for r in reports}
keep = []
for inc in incidents:
    nums = json.loads(inc["reports"] or "[]")
    rs = [rep[str(n)] for n in nums if str(n) in rep]
    if not rs:
        continue
    first = min(r["date_submitted"][:10] for r in rs)
    if not (WINDOW_START <= first <= WINDOW_END):
        continue
    rs.sort(key=lambda r: r["date_submitted"])
    keep.append({
        "incident_id": int(inc["incident_id"]),
        "title": inc["title"],
        "description": inc["description"],
        "incident_date": inc["date"],
        "added": first,
        "deployers": json.loads(inc["Alleged deployer of AI system"] or "[]"),
        "developers": json.loads(inc["Alleged developer of AI system"] or "[]"),
        "harmed": json.loads(inc["Alleged harmed or nearly harmed parties"] or "[]"),
        "reports": [{"report_number": int(r["report_number"]), "title": r["title"], "url": r["url"],
                     "source": r["source_domain"], "published": r["date_published"][:10],
                     "text": r["text"][:6000]} for r in rs[:3]],
    })
keep.sort(key=lambda x: x["incident_id"])
meta = {"source": SNAPSHOT, "window": [WINDOW_START, WINDOW_END], "snapshot_incidents": len(incidents)}
# Full text (news report text) stays in the run's work folder; it is not committed.
json.dump({**meta, "incidents": keep}, open("data/work/incidents_full.json", "w"), indent=1)
public = [{**{k: v for k, v in i.items() if k != "reports"},
           "reports": [{k: r[k] for k in ("report_number", "title", "url", "source", "published")}
                       for r in i["reports"]]} for i in keep]
json.dump({**meta, "license": "AI Incident Database, CC BY-SA 4.0", "incidents": public},
          open("data/incidents.json", "w"), indent=1)
print(len(incidents), "incidents in snapshot;", len(keep), "added in window")
