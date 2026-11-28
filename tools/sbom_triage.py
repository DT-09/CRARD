#!/usr/bin/env python3
"""Local-first CycloneDX SBOM to OSV triage helper.

Queries OSV by exact package URL (purl) or ecosystem/name/version.
Results are leads for human review, not proof of product impact or legal reportability.
No SBOM is uploaded to this repository or a hosted service by this tool.
"""
from __future__ import annotations
import argparse, datetime as dt, hashlib, json, pathlib, sys, urllib.request, urllib.error

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
CISA_KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

def load_sbom(path: pathlib.Path):
    raw = path.read_bytes()
    data = json.loads(raw)
    if data.get("bomFormat") != "CycloneDX":
        raise ValueError("Only CycloneDX JSON SBOMs are supported by this command.")
    components = data.get("components", [])
    out=[]
    for c in components:
        purl=c.get("purl")
        name=c.get("name")
        version=c.get("version")
        ecosystem=(c.get("group") or "").strip()
        if not purl and not (name and version):
            continue
        item={"name":name,"version":version,"purl":purl}
        if purl:
            item["package"]={"purl":purl}
        else:
            item["package"]={"name":name,"ecosystem":ecosystem or "OSS-FUZZ"}
            item["version"]=version
        out.append(item)
    return raw, out

def post_json(url, payload, timeout):
    req=urllib.request.Request(url, data=json.dumps(payload).encode(), headers={"Content-Type":"application/json","User-Agent":"CRA-Reporting-Desk-local-triage/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())

def get_kev(timeout):
    req=urllib.request.Request(CISA_KEV, headers={"User-Agent":"CRA-Reporting-Desk-local-triage/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data=json.loads(r.read())
    return {v.get("cveID") for v in data.get("vulnerabilities",[])}, data.get("dateReleased")

def run(args):
    path=pathlib.Path(args.sbom)
    raw, components=load_sbom(path)
    if not components:
        raise ValueError("No components with a purl or name/version were found.")
    results=[]
    for offset in range(0,len(components),args.batch_size):
        batch=components[offset:offset+args.batch_size]
        response=post_json(OSV_BATCH,{"queries":[{"package":c["package"],"version":c.get("version")} for c in batch]},args.timeout)
        for comp, match in zip(batch,response.get("results",[])):
            for vuln in match.get("vulns",[]):
                results.append({
                    "component":comp,
                    "id":vuln.get("id"),
                    "modified":vuln.get("modified"),
                    "summary":vuln.get("summary"),
                    "details":vuln.get("details"),
                    "references":vuln.get("references",[]),
                    "affected":vuln.get("affected",[]),
                    "triage_status":"REVIEW_REQUIRED",
                    "product_impact":"NOT_ASSESSED",
                    "legal_reportability":"NOT_ASSESSED"
                })
    try:
        kev_ids, kev_date=get_kev(args.timeout)
        for finding in results:
            finding["in_cisa_kev"]=finding["id"] in kev_ids
        kev_status={"available":True,"catalog_date":kev_date}
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        kev_status={"available":False,"error":str(exc)}
        for finding in results: finding["in_cisa_kev"]=None
    report={
        "generated_utc":dt.datetime.now(dt.timezone.utc).isoformat(),
        "sbom_file":path.name,
        "sbom_sha256":hashlib.sha256(raw).hexdigest(),
        "component_count":len(components),
        "finding_count":len(results),
        "sources":{"osv":"https://osv.dev/","cisa_kev":CISA_KEV,"cisa_kev_status":kev_status},
        "limitations":[
            "A package-level OSV match is a candidate finding, not confirmation of product impact.",
            "The tool does not assess reachability, configuration, exploitability in the product or statutory reportability.",
            "CISA KEV presence is an exploitation signal, not a legal conclusion.",
            "Only CycloneDX JSON is supported; validate SBOM provenance and completeness separately.",
            "Network source availability and data freshness can affect results."
        ],
        "findings":results
    }
    out=pathlib.Path(args.output)
    out.write_text(json.dumps(report,indent=2),encoding="utf-8")
    print(f"Wrote {len(results)} candidate findings from {len(components)} components to {out}")
    print("Every result is REVIEW_REQUIRED. No legal/reportability decision was made.")
    return 0

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("sbom",help="Path to CycloneDX JSON SBOM")
    p.add_argument("-o","--output",default="triage-results.json")
    p.add_argument("--batch-size",type=int,default=100)
    p.add_argument("--timeout",type=int,default=25)
    a=p.parse_args()
    if not 1<=a.batch_size<=1000: p.error("--batch-size must be between 1 and 1000")
    try: return run(a)
    except (OSError,ValueError,json.JSONDecodeError,urllib.error.URLError,TimeoutError) as e:
        print(f"error: {e}",file=sys.stderr); return 2
if __name__=="__main__": raise SystemExit(main())
