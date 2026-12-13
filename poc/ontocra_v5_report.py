#!/usr/bin/env python3
"""
OntoCRA v5 — Phase 2 assessor/audit report pack.

Consumes the pipeline outputs (ontocra_v5_results.json + review/*.review.json) and produces,
per product, an auditable TIC artifact:
  * requirement -> evidence -> verdict TRACEABILITY MATRIX (all Annex I items, with provenance)
  * GAP REPORT (blockers + the reasoner's remediation actions)
  * ASSESSOR SIGN-OFF block
as self-contained HTML (printable to PDF) and a CSV matrix, plus an index.html.

No owlready2 / Java needed — this reads the JSON the reasoning step already wrote.

Usage:
  python ontocra_v5_report.py            # reads ./ontocra_v5_results.json and ./review, writes ./reports
"""
import os, re, json, html, csv, sys
from datetime import datetime

_HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.join(_HERE, "ontocra_v5_results.json")
REVIEW_DIR = os.path.join(_HERE, "review")
OUT_DIR = os.path.join(_HERE, "reports")

# requirement metadata (id -> (part, CRA reference, short title)) — mirrors OntoCRA_v5.owl
REQMETA = {
 "ER_RiskBasedDesign":("Part I","Annex I Part I (1)","Risk-based secure design"),
 "ER_NoKnownExploitableVuln":("Part I","Annex I Part I (2)(a)","No known exploitable vulnerabilities"),
 "ER_SecureByDefault":("Part I","Annex I Part I (2)(b)","Secure-by-default + reset"),
 "ER_SecurityUpdates":("Part I","Annex I Part I (2)(c)","Addressable via security updates"),
 "ER_AccessControl":("Part I","Annex I Part I (2)(d)","Protection from unauthorised access"),
 "ER_Confidentiality":("Part I","Annex I Part I (2)(e)","Confidentiality (encryption)"),
 "ER_Integrity":("Part I","Annex I Part I (2)(f)","Integrity of data/commands/config"),
 "ER_DataMinimisation":("Part I","Annex I Part I (2)(g)","Data minimisation"),
 "ER_Availability":("Part I","Annex I Part I (2)(h)","Availability + DoS resilience"),
 "ER_MinimiseExternalImpact":("Part I","Annex I Part I (2)(i)","No harm to other devices/networks"),
 "ER_AttackSurface":("Part I","Annex I Part I (2)(j)","Limit attack surfaces"),
 "ER_IncidentMitigation":("Part I","Annex I Part I (2)(k)","Exploitation-mitigation techniques"),
 "ER_SecurityLogging":("Part I","Annex I Part I (2)(l)","Security logging/monitoring"),
 "ER_SecureDeletion":("Part I","Annex I Part I (2)(m)","Secure deletion/transfer"),
 "VU_SBOM":("Part II","Annex I Part II (1)","SBOM (machine-readable)"),
 "VU_Remediate":("Part II","Annex I Part II (2)","Remediate without delay"),
 "VU_Testing":("Part II","Annex I Part II (3)","Regular testing & reviews"),
 "VU_DisclosePatched":("Part II","Annex I Part II (4)","Publish fixed-vuln info"),
 "VU_CVDPolicy":("Part II","Annex I Part II (5)","Coordinated disclosure policy"),
 "VU_ShareInfo":("Part II","Annex I Part II (6)","Facilitate vuln info sharing"),
 "VU_SecureDistribution":("Part II","Annex I Part II (7)","Secure, timely update distribution"),
 "VU_FreeUpdates":("Part II","Annex I Part II (8)","Free, prompt updates + advisories"),
 "LC_TechnicalDocumentation":("Lifecycle","Art. 31 / Annex VII","Technical documentation"),
 "LC_IncidentReporting":("Lifecycle","Art. 14","Incident/vuln reporting readiness"),
}
REASON_TEXT = {
 "Reason_Compliant":"Meets the modelled CRA essential and vulnerability requirements.",
 "Reason_ExploitedVulnerability":"A known exploited vulnerability is present; it must be remediated before placing on the market (Annex I Part I (2)(a)).",
 "Reason_CriticalCVSS":"An unpatched critical-severity vulnerability is present.",
 "Reason_MissingSBOM":"No SBOM evidence (Annex I Part II (1)).",
 "Reason_MissingTechnicalDocumentation":"Technical documentation not evidenced (Art. 31 / Annex VII).",
 "Reason_MissingVulnerabilityHandlingProcess":"Vulnerability-handling process not evidenced (Annex I Part II).",
 "Reason_MissingIncidentReporting":"Incident-reporting readiness not evidenced (Art. 14).",
 "Reason_InsufficientSupport":"Security-update support period does not cover the expected product lifetime / 5-year minimum (Art. 13(8)).",
 "Reason_EssentialRequirementNotMet":"One or more Annex I Part I essential requirements are not met/confirmed.",
}
E = lambda s: html.escape(str(s if s is not None else ""))

def load_results():
    if not os.path.exists(RESULTS):
        sys.exit(f"Results file not found: {RESULTS}\nRun the pipeline first (py ontocra_v5_pipeline.py).")
    return json.load(open(RESULTS, encoding="utf-8"))

def load_review(product):
    for fn in os.listdir(REVIEW_DIR) if os.path.isdir(REVIEW_DIR) else []:
        if fn.endswith(".review.json"):
            rv = json.load(open(os.path.join(REVIEW_DIR, fn), encoding="utf-8"))
            if rv.get("product") == product:
                return rv
    return None

def eff_status(req):
    """Effective verdict for the matrix, honouring any human edit."""
    st = req.get("status")
    if st == "confirmed": return "Met (confirmed)"
    if st == "rejected":  return "Not met (rejected)"
    return "Met" if req.get("satisfied") else "Needs confirmation"

STATUS_CLASS = {"Met":"ok","Met (confirmed)":"ok","Needs confirmation":"warn","Not met (rejected)":"bad"}

def rows_for(review):
    """Return matrix rows ordered Part I, Part II, Lifecycle."""
    byid = {r["id"]: r for r in review.get("requirements", [])} if review else {}
    order = [k for k in REQMETA]  # dict preserves insertion order = Part I, II, Lifecycle
    rows = []
    for rid in order:
        part, ref, title = REQMETA[rid]
        r = byid.get(rid, {})
        rows.append({
            "id": rid, "part": part, "ref": ref, "title": title,
            "verdict": eff_status(r) if r else "Not assessed",
            "source": r.get("source") or (review.get("source") if review else ""),
            "locator": r.get("locator") or "", "confidence": r.get("confidence"),
            "method": r.get("method") or "", "snippet": r.get("snippet") or "",
        })
    return rows

def badge(decision):
    d = decision or "AssessmentPending"
    cls = {"DoC_Granted":"ok","BannedFromMarket":"bad","AssessmentPending":"warn"}.get(d, "warn")
    label = {"DoC_Granted":"DoC can be granted","BannedFromMarket":"Banned from market",
             "AssessmentPending":"Assessment pending"}.get(d, d)
    return cls, label

CSS = """
*{box-sizing:border-box} body{font:14px/1.5 -apple-system,Segoe UI,Roboto,Arial,sans-serif;color:#1a2330;margin:0;background:#f3f7f4}
.wrap{max-width:1040px;margin:0 auto;padding:24px}
header{background:#006B52;color:#fff;padding:18px 24px;border-radius:10px;margin-bottom:18px}
header h1{margin:0 0 4px;font-size:20px} header .sub{opacity:.9;font-size:13px}
.badge{display:inline-block;padding:4px 12px;border-radius:999px;font-weight:700;font-size:13px;color:#fff}
.ok{background:#1b7f4b} .warn{background:#b7791f} .bad{background:#b5443f}
.pill{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12px;font-weight:600}
.pill.ok{background:#e3f3ea;color:#1b7f4b} .pill.warn{background:#fcefd6;color:#8a5a00} .pill.bad{background:#f8e0de;color:#b5443f}
.card{background:#fff;border:1px solid #e2e8e4;border-radius:10px;padding:16px 18px;margin-bottom:16px}
.card h2{margin:0 0 10px;font-size:15px;color:#006B52}
.meta{display:flex;flex-wrap:wrap;gap:8px 22px;font-size:13px;color:#39424f}
.meta b{color:#1a2330}
table{width:100%;border-collapse:collapse;font-size:12.5px}
th,td{text-align:left;padding:7px 8px;border-bottom:1px solid #eef2ef;vertical-align:top}
th{background:#eef5f1;color:#124;position:sticky;top:0}
.part{background:#f6faf8;font-weight:700;color:#006B52}
.snip{color:#5b6472;font-size:11.5px}
.gap{border-left:4px solid #b5443f;padding:8px 12px;background:#fcf2f1;border-radius:4px;margin:8px 0}
.gap.ok{border-color:#1b7f4b;background:#eff7f1}
.sign{display:flex;gap:24px;flex-wrap:wrap}
.sign div{flex:1;min-width:200px} .line{border-bottom:1px solid #9aa4ad;height:26px;margin-top:18px}
.disclaimer{font-size:11.5px;color:#6b7580;margin-top:10px}
@media print{body{background:#fff}.card,header{break-inside:avoid}}
"""

def product_html(res, review):
    cls, label = badge(res.get("finalDecision"))
    prov = "Provisional — pending assessor confirmation" if res.get("provisional") else "Confirmed by assessor"
    rows = rows_for(review)
    met = sum(1 for r in rows if r["verdict"].startswith("Met"))
    needs = sum(1 for r in rows if r["verdict"] == "Needs confirmation")
    p1 = [r for r in rows if r["part"] == "Part I"]; p1met = sum(1 for r in p1 if r["verdict"].startswith("Met"))
    p2 = [r for r in rows if r["part"] == "Part II"]; p2met = sum(1 for r in p2 if r["verdict"].startswith("Met"))
    a = (review or {}).get("assessment", {}) or {}
    facts = (review or {}).get("facts", {}) or {}

    # gap report
    gaps = []
    for rsn in res.get("reasons", []):
        gaps.append(REASON_TEXT.get(rsn, rsn))
    remed = res.get("remediation", [])

    # matrix rows html, grouped
    trs = []
    last_part = None
    for r in rows:
        if r["part"] != last_part:
            trs.append(f'<tr class="part"><td colspan="6">{E(r["part"])}</td></tr>'); last_part = r["part"]
        sc = STATUS_CLASS.get(r["verdict"], "warn")
        conf = "" if r["confidence"] is None else f'{float(r["confidence"]):.2f}'
        trs.append(
            f'<tr><td><b>{E(r["title"])}</b><br><span class="snip">{E(r["id"])} · {E(r["ref"])}</span></td>'
            f'<td><span class="pill {sc}">{E(r["verdict"])}</span></td>'
            f'<td>{E(r["source"])}</td><td>{E(r["locator"])}</td><td>{E(conf)} {E(r["method"])}</td>'
            f'<td class="snip">{E(r["snippet"])}</td></tr>')

    gap_html = ""
    if res.get("finalDecision") == "DoC_Granted":
        gap_html = '<div class="gap ok">No blocking gaps under the modelled rules. Human review still required before issuing a Declaration of Conformity.</div>'
    else:
        for g in gaps:
            gap_html += f'<div class="gap">{E(g)}</div>'
        to_verify = [r for r in rows if not r["verdict"].startswith("Met")]
        if to_verify:
            gap_html += "<p style='margin:10px 0 2px'><b>Items to verify or resolve</b></p><ul>" + \
                "".join(f'<li>{E(r["title"])} <span class="snip">({E(r["ref"])}) — {E(r["verdict"])}</span></li>'
                        for r in to_verify) + "</ul>"
        if remed:
            gap_html += "<p style='margin:10px 0 2px'><b>Recommended remediation</b></p><ul>" + \
                        "".join(f"<li>{E(x.replace('Remediate_',''))}</li>" for x in remed) + "</ul>"

    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CRA Assessment — {E(res['product'])}</title><style>{CSS}</style></head><body><div class="wrap">
<header>
  <h1>CRA Documentation Assessment Record</h1>
  <div class="sub">{E(res['product'])} &middot; OntoCRA-NS v5 &middot; generated {datetime.now():%Y-%m-%d %H:%M}</div>
</header>

<div class="card">
  <span class="badge {cls}">{E(label)}</span> &nbsp; <span class="pill {'warn' if res.get('provisional') else 'ok'}">{E(prov)}</span>
  <div class="meta" style="margin-top:12px">
    <span>Product class: <b>{E(', '.join(res.get('productClasses', [])) or '—')}</b></span>
    <span>Conformity route: <b>{E(', '.join(res.get('conformityRoute', [])) or '—')}</b></span>
    <span>Notified body: <b>{E(res.get('requiresNotifiedBody', []))}</b></span>
    <span>Expected lifetime: <b>{E(facts.get('expectedLifetimeYears'))}</b></span>
    <span>Support period: <b>{E(facts.get('supportPeriodYears'))}</b> yrs</span>
  </div>
  <div class="meta" style="margin-top:6px">
    <span>Annex I Part I met: <b>{p1met}/{len(p1)}</b></span>
    <span>Annex I Part II met: <b>{p2met}/{len(p2)}</b></span>
    <span>Total evidenced: <b>{met}/{len(rows)}</b></span>
    <span>Needs confirmation: <b>{needs}</b></span>
  </div>
</div>

<div class="card"><h2>Gap report</h2>{gap_html}</div>

<div class="card"><h2>Requirement &rarr; evidence &rarr; verdict (traceability matrix)</h2>
<table><thead><tr><th>Requirement (CRA ref)</th><th>Verdict</th><th>Source</th><th>Locator</th><th>Conf./method</th><th>Evidence snippet</th></tr></thead>
<tbody>{''.join(trs)}</tbody></table>
<p class="snip" style="margin-top:8px">Verdicts: <b>Met</b> = evidence found by extractor; <b>Needs confirmation</b> = not auto-detected, assessor to verify (not "proven absent"); <b>confirmed/rejected</b> = assessor decision.</p>
</div>

<div class="card"><h2>Assessor sign-off</h2>
<div class="sign">
  <div>Assessor name<br><div class="line">{E(a.get('assessorName') or '')}</div></div>
  <div>Date<br><div class="line">{E(a.get('status')=='confirmed' and datetime.now().strftime('%Y-%m-%d') or '')}</div></div>
  <div>Status<br><div class="line">{E(a.get('status') or 'draft')}</div></div>
</div>
<p style="margin-top:10px">Notes: {E(a.get('notes') or '')}</p>
<div class="disclaimer">This record is produced by OntoCRA-NS v5 as decision support for a structured review against EU CRA (Reg (EU) 2024/2847) Annex I. It is not a Declaration of Conformity, confers no presumption of conformity, and does not replace the accredited assessor's judgement. Regulatory mappings are the authors' interpretation; verify against the Official Journal text and applicable harmonised standards.</div>
</div>
</div></body></html>"""

def write_csv(path, product, rows):
    with open(path, "w", newline="", encoding="utf-8") as fd:
        wtr = csv.writer(fd)
        wtr.writerow(["product","requirement_id","title","part","cra_ref","verdict","source","locator","confidence","method","snippet"])
        for r in rows:
            wtr.writerow([product, r["id"], r["title"], r["part"], r["ref"], r["verdict"],
                          r["source"], r["locator"], ("" if r["confidence"] is None else r["confidence"]),
                          r["method"], r["snippet"]])

def main():
    results = load_results()
    os.makedirs(OUT_DIR, exist_ok=True)
    index = []
    for res in results:
        product = res["product"]
        review = load_review(product)
        rows = rows_for(review)
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", product)[:80]
        hpath = os.path.join(OUT_DIR, f"Assessment_{safe}.html")
        cpath = os.path.join(OUT_DIR, f"Matrix_{safe}.csv")
        open(hpath, "w", encoding="utf-8").write(product_html(res, review))
        write_csv(cpath, product, rows)
        cls, label = badge(res.get("finalDecision"))
        index.append((product, label, cls, os.path.basename(hpath), os.path.basename(cpath), res.get("provisional")))
        print(f"  {product:40} {res.get('finalDecision'):18} -> {os.path.basename(hpath)}")

    # index.html
    items = "".join(
        f'<li><span class="pill {c}">{E(l)}</span> <a href="{E(h)}">{E(p)}</a> '
        f'<span class="snip">({"provisional" if prov else "confirmed"}, <a href="{E(cv)}">CSV</a>)</span></li>'
        for (p, l, c, h, cv, prov) in index)
    open(os.path.join(OUT_DIR, "index.html"), "w", encoding="utf-8").write(
        f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>OntoCRA v5 — assessment reports</title>
<style>{CSS}</style></head><body><div class="wrap"><header><h1>OntoCRA-NS v5 — assessment reports</h1>
<div class="sub">generated {datetime.now():%Y-%m-%d %H:%M}</div></header>
<div class="card"><ul style="line-height:2">{items}</ul></div></div></body></html>""")
    print(f"\nReports written to: {OUT_DIR}\nOpen reports/index.html")

if __name__ == "__main__":
    main()
