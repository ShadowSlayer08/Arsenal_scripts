#!/usr/bin/env bash
#
# report.sh — unified engagement report builder
# =============================================================================
#   Ingests the --json output of any arsenal analyser (one JSON object per line)
#   and renders one consolidated report: Markdown (with an executive summary and
#   severity-sorted findings), CSV, plain text, merged JSON, or SARIF 2.1.0.
#
#   Severity + score for every finding come from the one shared model in
#   lib/severity.py, so the report ranks findings the same way the graph and the
#   webapp do. Objects are the shared shape {tool,host,port?,problems[]} (+ any
#   cves[]/kev/exploits fields, which enrich KEV/exploit tallies).
# =============================================================================
#
#   Requires: python3.
#
#   Usage:
#     <tool> --json ... | report.sh                      # Markdown to stdout
#     report.sh --format sarif results.jsonl > out.sarif # SARIF 2.1.0
#     report.sh --format csv  a.json b.json > report.csv
#     report.sh --title "Acme VAPT" --only-findings *.jsonl
#
#   --format  md | csv | txt | json | sarif      (default: md)
#   --title   STRING                             report heading
#   --only-findings                              omit targets with no findings
#
set -uo pipefail

FORMAT="md"; TITLE="Arsenal report"; ONLY_FINDINGS=0; FILES=()
LIBDIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
have() { command -v "$1" >/dev/null 2>&1; }
err() { printf '[x] %s\n' "$*" >&2; }
usage() { awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --format) FORMAT="${2:?}"; shift 2 ;;
        --title)  TITLE="${2:?}"; shift 2 ;;
        --only-findings) ONLY_FINDINGS=1; shift ;;
        -h|--help) usage; exit 0 ;;
        -*) err "unknown option: $1"; usage; exit 2 ;;
        *) FILES+=("$1"); shift ;;
    esac
done
case "$FORMAT" in md|csv|txt|json|sarif) ;; *) err "bad --format: $FORMAT"; exit 2 ;; esac
have python3 || { err "python3 required"; exit 2; }

input() { if [[ ${#FILES[@]} -gt 0 ]]; then cat "${FILES[@]}"; else cat; fi; }

input | TITLE="$TITLE" FORMAT="$FORMAT" ONLY="$ONLY_FINDINGS" LIBDIR="$LIBDIR" python3 -c '
import sys, os, json, csv
sys.path.insert(0, os.environ["LIBDIR"])
try:
    from severity import classify, rank
except Exception:
    def classify(t, cve_rows=None): return {"severity":"info","score":0.0,"basis":"n/a"}
    def rank(s): return {"critical":0,"high":1,"medium":2,"low":3,"info":4}.get(s,5)

title=os.environ.get("TITLE","Arsenal report"); fmt=os.environ.get("FORMAT","md"); only=os.environ.get("ONLY")=="1"

rows=[]   # dicts: tool,target,text,severity,score,kev,exploit
objs=[]; bad=0
for line in sys.stdin:
    line=line.strip()
    if not line or line[0] not in "{[": continue
    try: o=json.loads(line)
    except Exception: bad+=1; continue
    for obj in (o if isinstance(o,list) else [o]):
        if not isinstance(obj,dict): continue
        objs.append(obj)
        tool=str(obj.get("tool",obj.get("source","?")))
        host=str(obj.get("host",obj.get("target",obj.get("url","?")))); port=obj.get("port","")
        target=f"{host}:{port}" if port not in ("",None) else host
        cverows=obj.get("cves") or None
        finds=obj.get("problems") or obj.get("findings") or []
        if isinstance(finds,str): finds=[finds]
        # object-level enrichment signals
        okev=bool(obj.get("kev")) or any((isinstance(r,dict) and r.get("kev")) for r in (cverows or []))
        oexp=bool(obj.get("cve_refs") or obj.get("exploits")) or any((isinstance(r,dict) and r.get("exploits")) for r in (cverows or []))
        if finds:
            for f in finds:
                f=str(f)
                c=classify(f)   # per-line; vulndb strings embed their own "CVSS X.X"
                kev=okev or "kev" in f.lower()
                exp=oexp or "exploit" in f.lower()
                rows.append({"tool":tool,"target":target,"text":f,"severity":c["severity"],"score":c["score"],"kev":kev,"exploit":exp})
        elif not only:
            rows.append({"tool":tool,"target":target,"text":"","severity":"ok","score":0.0,"kev":False,"exploit":False})

find_rows=[r for r in rows if r["text"]]
n_find=len(find_rows); n_tgt=len({r["target"] for r in rows})
counts={}
for r in find_rows: counts[r["severity"]]=counts.get(r["severity"],0)+1
n_kev=sum(1 for r in find_rows if r["kev"]); n_exp=sum(1 for r in find_rows if r["exploit"])
find_rows.sort(key=lambda r:(rank(r["severity"]), 0 if r["kev"] else 1, 0 if r["exploit"] else 1, -r["score"]))

def esc(x): return str(x).replace("|","\\|")

if fmt=="json":
    print(json.dumps({"title":title,"targets":n_tgt,"findings":n_find,
        "severity_counts":counts,"kev":n_kev,"exploitable":n_exp,
        "results":[dict(r) for r in find_rows]}, indent=2))

elif fmt=="sarif":
    rules={}; results=[]
    for r in find_rows:
        rid=(r["tool"]+":"+r["severity"])
        rules.setdefault(rid,{"id":rid,"shortDescription":{"text":"%s (%s)"%(r["tool"],r["severity"])},
            "defaultConfiguration":{"level":{"critical":"error","high":"error","medium":"warning","low":"note","info":"none"}.get(r["severity"],"note")}})
        results.append({"ruleId":rid,
            "level":{"critical":"error","high":"error","medium":"warning","low":"note","info":"none"}.get(r["severity"],"note"),
            "message":{"text":r["text"]},
            "properties":{"security-severity":str(r["score"]),"kev":r["kev"],"exploit":r["exploit"],"target":r["target"]},
            "locations":[{"physicalLocation":{"artifactLocation":{"uri":r["target"]}}}]})
    print(json.dumps({"$schema":"https://json.schemastore.org/sarif-2.1.0.json","version":"2.1.0",
        "runs":[{"tool":{"driver":{"name":"Arsenal","informationUri":"https://github.com/ShadowSlayer08/Arsenal_scripts",
        "rules":list(rules.values())}},"results":results}]}, indent=2))

elif fmt=="csv":
    w=csv.writer(sys.stdout); w.writerow(["severity","score","tool","target","kev","exploit","finding"])
    for r in find_rows: w.writerow([r["severity"],r["score"],r["tool"],r["target"],int(r["kev"]),int(r["exploit"]),r["text"]])
    if not only:
        for r in rows:
            if not r["text"]: w.writerow(["ok","","","%s"%r["target"],0,0,"(no findings)"])

elif fmt=="txt":
    print(title); print("="*len(title))
    print("targets %d   findings %d   (crit %d / high %d / med %d / low %d)   KEV %d   exploitable %d" % (
        n_tgt,n_find,counts.get("critical",0),counts.get("high",0),counts.get("medium",0),counts.get("low",0),n_kev,n_exp))
    print()
    for r in find_rows:
        tag=("KEV " if r["kev"] else "")+("EXPLOIT " if r["exploit"] else "")
        print("  [%-8s %4s] %-14s %s%s" % (r["severity"],r["score"],r["tool"],tag,r["text"]))
    if not find_rows: print("  no findings")

else:  # md
    print(f"# {title}\n")
    print("## Executive summary\n")
    print(f"- **Targets:** {n_tgt}  |  **Findings:** {n_find}")
    print(f"- **By severity:** "+("  ".join(f"{s} {counts[s]}" for s in ("critical","high","medium","low") if counts.get(s)) or "none"))
    print(f"- **On CISA KEV:** {n_kev}  |  **With a public exploit:** {n_exp}")
    if bad: print(f"- _{bad} input line(s) were not valid JSON and were skipped._")
    top=[r for r in find_rows if r["severity"] in ("critical","high")][:8]
    if top:
        print("\n**Top risks:**\n")
        for r in top:
            tag=("`KEV` " if r["kev"] else "")+("`exploit` " if r["exploit"] else "")
            print("- `%s` (%s) %s%s - %s" % (r["severity"], r["score"], tag, esc(r["target"]), esc(r["text"])))
    print("\n## Findings\n")
    print("| Severity | Score | Target | Tool | KEV | Exploit | Finding |")
    print("| --- | --- | --- | --- | --- | --- | --- |")
    for r in find_rows:
        kv="yes" if r["kev"] else ""; ex="yes" if r["exploit"] else ""
        print("| %s | %s | %s | %s | %s | %s | %s |" % (r["severity"], r["score"], esc(r["target"]), esc(r["tool"]), kv, ex, esc(r["text"])))
    if not find_rows: print("| info | 0 | - | - | | | _no findings_ |")
sys.exit(0)
'
