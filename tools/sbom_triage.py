#!/usr/bin/env python3
"""Local-first CycloneDX SBOM to OSV triage helper.

Queries OSV by exact package URL (purl) and component version.
Results are leads for human review, not proof of product impact or legal reportability.
No SBOM file is uploaded; package identifiers and versions are sent to OSV.
"""
from __future__ import annotations
import argparse, datetime as dt, hashlib, json, pathlib, sys, urllib.request, urllib.error

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
CISA_KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

def load_sbom(path: pathlib.Path):
    raw = path.read_bytes()
    data = json.loads(raw)
    if data.get("bomFormat") != "CycloneDX":
        raise ValueError("Only CycloneDX JSON SBOMs are supported.")
    out, skipped = [], 0
    for c in data.get("components", []):
        purl, version = c.get("purl"), c.get("version")
        if not purl or not version:
            skipped += 1
            continue
        out.append({"name": c.get("name"), "version": version, "purl": purl,
                    "package": {"purl": purl}})
    return raw, out, skipped

def post_json(url, payload, timeout):
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
        headers={"Content-Type":"application/json","User-Agent":"CRA-Reporting-Desk-local-triage/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())

def get_kev(timeout):
    req=urllib.request.Request(CISA_KEV,headers={"User-Agent":"CRA-Reporting-Desk-local-triage/1.0"})
    with urllib.request.urlopen(req,timeout=timeout) as r: data=json.loads(r.read())
    return {v.get("cveID") for v in data.get("vulnerabilities",[])},data.get("dateReleased")

def run(args):
    path=pathlib.Path(args.sbom)
    raw, components, skipped=load_sbom(path)
    if not components: raise ValueError("No components with both a purl and version were found.")
    results=[]
    for offset in range(0,len(components),args.batch_size):
        batch=components[offset:offset+args.batch_size]
        response=post_json(OSV_BATCH,{"queries":[{"package":c["package"],"version":c["version"]} for c in batch]},args.timeout)
        for comp,match in zip(batch,response.get("results",[])):
            for vuln in match.get("vulns",[]):
                results.append({"component":comp,"id":vuln.get("id"),"modified":vuln.get("modified"),
                    "summary":vuln.get("summary"),"details":vuln.get("details"),
                    "references":vuln.get("references",[]),"affected":vuln.get("affected",[]),
                    "triage_status":"REVIEW_REQUIRED","product_impact":"NOT_ASSESSED",
                    "legal_reportability":"NOT_ASSESSED"})
    try:
        kev_ids,kev_date=get_kev(args.timeout)
        for f in results: f["in_cisa_kev"]=f["id"] in kev_ids
        kev_status={"available":True,"catalog_date":kev_date}
    except (urllib.error.URLError,TimeoutError,json.JSONDecodeError) as exc:
        kev_status={"available":False,"error":str(exc)}
        for f in results: f["in_cisa_kev"]=None
    report={"generated_utc":dt.datetime.now(dt.timezone.utc).isoformat(),"sbom_file":path.name,
        "sbom_sha256":hashlib.sha256(raw).hexdigest(),"component_count":len(components),
        "components_skipped_without_purl_or_version":skipped,"finding_count":len(results),
        "sources":{"osv":"https://osv.dev/","cisa_kev":CISA_KEV,"cisa_kev_status":kev_status},
        "limitations":["A package-level OSV match is a candidate finding, not confirmation of product impact.",
        "The tool does not assess reachability, configuration, exploitability in the product or statutory reportability.",
        "CISA KEV presence is an exploitation signal, not a legal conclusion.",
        "Only CycloneDX JSON components with purl and version are queried; validate SBOM provenance and completeness.",
        "Network source availability and freshness can affect results."],"findings":results}
    out=pathlib.Path(args.output);out.write_text(json.dumps(report,indent=2),encoding="utf-8")
    print(f"Wrote {len(results)} candidate findings from {len(components)} components to {out}")
    print(f"Skipped {skipped} components without purl and version. Every result requires human review.")
    return 0

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("sbom",help="Path to CycloneDX JSON SBOM")
    p.add_argument("-o","--output",default="triage-results.json")
    p.add_argument("--batch-size",type=int,default=100)
    p.add_argument("--timeout",type=int,default=25)
    a=p.parse_args()
    if not 1<=a.batch_size<=1000:p.error("--batch-size must be between 1 and 1000")
    try:return run(a)
    except (OSError,ValueError,json.JSONDecodeError,urllib.error.URLError,TimeoutError) as e:
        print(f"error: {e}",file=sys.stderr);return 2
if __name__=="__main__":raise SystemExit(main())
