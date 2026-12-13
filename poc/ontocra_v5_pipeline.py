#!/usr/bin/env python3
"""
OntoCRA v5 pipeline (Phase 1) — extraction -> provenance -> human confirm -> reasoning -> report.

Design notes
------------
* Closed-world: the v5 decision rules read boolean flags. OWL cannot infer the ABSENCE of
  evidence, so this extractor sets every gate flag explicitly (true/false). A keyword *miss*
  is recorded as satisfied=false with status="needs_confirmation" and low confidence — i.e.
  "not found, a human must confirm", NOT "proven absent". This is decision-support, not a verdict.
* Extractor seam: EvidenceExtractor is an interface; KeywordExtractor is the current
  implementation. A future LLM/NER extractor only needs to implement .extract() and return the
  same EvidenceSet — nothing else changes.
* Provenance: every requirement decision carries source document + locator (line) + snippet +
  method + confidence, materialised as v5 Evidence individuals.

Usage
-----
  python ontocra_v5_pipeline.py --extract-only      # extraction + review JSON only (no owlready2/Java)
  python ontocra_v5_pipeline.py                      # full run: extract -> reason -> results.json (+PDF)
  python ontocra_v5_pipeline.py --confirmed          # treat reviewed JSONs as assessor-confirmed (final)

Full run requires owlready2 + Java (same stack as test_v5_reasoner.py). --extract-only does not.
"""
import os, re, json, sys, argparse, textwrap
from datetime import datetime

# ----------------------------------------------------------------------------- paths
_HERE = os.path.dirname(os.path.abspath(__file__))
def _first_existing(cands, default):
    for c in cands:
        if os.path.exists(c): return c
    return default
ONTO_PATH = _first_existing(
    [os.path.join(_HERE, "OntoCRA_v5.owl"), os.path.join(_HERE, "ontology", "OntoCRA_v5.owl"),
     os.path.join(_HERE, "..", "ontology", "OntoCRA_v5.owl")],
    os.path.join(_HERE, "OntoCRA_v5.owl"))
DOCS_DIR = _first_existing([os.path.join(_HERE, "docs"), os.path.join(_HERE, "..", "docs")],
                           os.path.join(_HERE, "docs"))
REVIEW_DIR = os.path.join(_HERE, "review")
OUT_JSON = os.path.join(_HERE, "ontocra_v5_results.json")
OUT_PDF  = os.path.join(_HERE, "OntoCRA_v5_Report.pdf")

# ----------------------------------------------------------------------------- requirement catalogue
# ids MUST match the individuals declared in OntoCRA_v5.owl
ESSENTIAL = {   # Annex I Part I
 "ER_RiskBasedDesign":      ("Risk-based secure design", ["risk assessment","threat model","secure development","security by design","secure-by-design","iec 62443"]),
 "ER_NoKnownExploitableVuln":("No known exploitable vulnerabilities", ["no known vulnerabil","without known exploitable","free of known"]),
 "ER_SecureByDefault":      ("Secure-by-default configuration", ["secure default","secure-by-default","factory reset","default configuration","reset to original"]),
 "ER_SecurityUpdates":      ("Vulnerabilities addressable via updates", ["security update","automatic update","firmware update","update notification","ota"]),
 "ER_AccessControl":        ("Protection from unauthorised access", ["authentication","mfa","multi-factor","access control","rbac","identity management","authorization"]),
 "ER_Confidentiality":      ("Confidentiality (encryption)", ["encryption","encrypted","tls","aes","at rest","in transit"]),
 "ER_Integrity":            ("Integrity of data/commands/config", ["integrity","signed","digital signature","tamper","secure boot","root of trust"]),
 "ER_DataMinimisation":     ("Data minimisation", ["data minimisation","data minimization","minimal data","only necessary data","adequate, relevant"]),
 "ER_Availability":         ("Availability + DoS resilience", ["availability","denial of service","dos","ddos","rate limit","high availability"]),
 "ER_MinimiseExternalImpact":("No harm to other devices/networks", ["impact on other","other devices","other networks","no adverse effect"]),
 "ER_AttackSurface":        ("Limit attack surfaces", ["attack surface","least privilege","minimis","disabled by default","external interface"]),
 "ER_IncidentMitigation":   ("Exploitation-mitigation techniques", ["exploitation mitigation","aslr","sandbox","mitigation technique","hardening"]),
 "ER_SecurityLogging":      ("Security logging/monitoring", ["logging","audit log","security log","monitoring","siem","syslog"]),
 "ER_SecureDeletion":       ("Secure deletion/transfer of data", ["secure deletion","secure delete","wipe","erase data","data removal","factory wipe"]),
}
VULN = {        # Annex I Part II
 "VU_SBOM":            ("SBOM (machine-readable)", ["sbom","software bill of materials","cyclonedx","spdx","bill of materials"]),
 "VU_Remediate":       ("Remediate vulnerabilities without delay", ["remediate","remediation","address vulnerabilit","without delay","patch"]),
 "VU_Testing":         ("Regular security testing & reviews", ["penetration test","security testing","sast","dast","security review","fuzz"]),
 "VU_DisclosePatched": ("Publish fixed-vulnerability info", ["advisory","security advisory","publish","release notes","disclose fixed"]),
 "VU_CVDPolicy":       ("Coordinated vulnerability disclosure policy", ["coordinated vulnerability disclosure","cvd","disclosure policy","security.txt","vulnerability disclosure"]),
 "VU_ShareInfo":       ("Facilitate sharing of vuln info", ["contact","report a vulnerability","security contact","report vulnerabilit"]),
 "VU_SecureDistribution":("Secure, timely update distribution", ["signed update","secure update","secure distribution","update channel","rollback"]),
 "VU_FreeUpdates":     ("Free, prompt updates + advisories", ["free of charge","without delay","free security update","no cost"]),
}
LIFECYCLE = {   # process
 "LC_TechnicalDocumentation": ("Technical documentation", ["technical documentation","annex vii","technical file","documentation"]),
 "LC_IncidentReporting":      ("Incident/vuln reporting readiness (24h/72h)", ["incident report","article 14","24 hours","72 hours","enisa","csirt","single reporting platform","early warning"]),
}

# ----------------------------------------------------------------------------- extractor seam
class EvidenceExtractor:
    """Interface. A future LLM/NER extractor implements extract() and returns the same shape."""
    method = "abstract"
    def extract(self, text: str, source: str) -> dict:
        raise NotImplementedError

def _kw_re(kw):
    # word-boundary match so short acronyms (dos, cvd, ota, aes, tls...) don't match inside other words
    return re.compile(r"(?<![a-z0-9])" + re.escape(kw) + r"(?![a-z0-9])", re.I)

_KW_CACHE = {}
def _find(text_lower, lines, keywords):
    """Return (found, line_no, snippet) for the first word-boundary keyword hit."""
    pats = [_KW_CACHE.setdefault(kw, _kw_re(kw)) for kw in keywords]
    for i, ln in enumerate(lines, 1):
        for p in pats:
            if p.search(ln):
                snip = ln.strip()
                return True, i, (snip[:160] + ("..." if len(snip) > 160 else ""))
    return False, None, None

class KeywordExtractor(EvidenceExtractor):
    method = "keyword"
    def extract(self, text, source):
        lines = text.splitlines()
        t = text.lower()

        def check(catalogue):
            out = {}
            for rid, (title, kws) in catalogue.items():
                found, line_no, snip = _find(t, lines, kws)
                out[rid] = {
                    "id": rid, "title": title,
                    "satisfied": bool(found),
                    "confidence": 0.7 if found else 0.35,
                    "locator": (f"line {line_no}" if line_no else None),
                    "snippet": snip,
                    "method": self.method,
                    "status": "extracted" if found else "needs_confirmation",
                }
            return out

        reqs = {}
        reqs.update(check(ESSENTIAL)); reqs.update(check(VULN)); reqs.update(check(LIFECYCLE))

        # --- structured facts ---
        def years(pattern):
            vals = []
            for m in re.finditer(pattern, t):
                try: vals.append(int(m.group(1)))
                except (ValueError, IndexError): pass
            return vals
        # lifetime: match both "lifetime ... N years" and "N years ... lifetime"
        life = (years(r"(?:lifetime|expected life|service life)[^.\n]{0,40}?(\d{1,4})\s*year")
                + years(r"(\d{1,4})\s*(?:-|\s)?years?[^.\n]{0,25}(?:lifetime|life)"))
        life_years = max(life) if life else None
        # support period: match both "N years ... support" and "support ... N years"
        sup = (years(r"(\d{1,4})\s*(?:-|\s)?years?[^.\n]{0,40}(?:support|security update|updates)")
               + years(r"(?:support period|security[- ]update support|support|updates)[^.\n]{0,40}?(\d{1,4})\s*year"))
        support_years = (max(sup) if sup else None)
        if support_years is None:
            if "five years" in t: support_years = 5
            elif "two years" in t: support_years = 2

        # vulnerability facts
        cves = re.findall(r"cve-\d{4}-\d{3,7}", t)
        exploited_words = any(w in t for w in
            ["actively exploited","known exploited","exploited in the wild","known-exploited","kev","cisa kev"])
        has_known_exploited = bool(cves) and exploited_words
        cvss_vals = [float(x) for x in re.findall(r"cvss[^0-9]{0,12}(\d{1,2}(?:\.\d)?)", t)]
        max_cvss = max(cvss_vals) if cvss_vals else None
        patched = any(w in t for w in ["patch available","patched","fixed in","remediated","update available"])
        has_unpatched_critical = bool(max_cvss and max_cvss >= 9.0 and not patched)

        # product category
        if any(w in t for w in ["critical product","annex iv"]): category = "critical"
        elif "class ii" in t or "class 2" in t: category = "importantII"
        elif "class i" in t or "important product" in t: category = "importantI"
        else: category = "default"

        facts = {
            "expectedLifetimeYears": life_years,
            "supportPeriodYears": support_years,
            "productCategory": category,
            "maxCvssBaseScore": max_cvss,
            "hasKnownExploitedVuln": has_known_exploited,
            "hasUnpatchedCriticalVuln": has_unpatched_critical,
            "cveIdentifiers": sorted(set(cves)),
        }

        # --- derive the v5 decision flags (closed-world) ---
        sat = {k: reqs[k]["satisfied"] for k in reqs}
        all_essential = all(sat[k] for k in ESSENTIAL)
        flags = {
            "hasSBOMEvidence": sat["VU_SBOM"],
            "hasTechDocEvidence": sat["LC_TechnicalDocumentation"],
            "hasVulnHandlingEvidence": (sat["VU_Remediate"] or sat["VU_CVDPolicy"] or sat["VU_DisclosePatched"]),
            "hasIncidentReportingEvidence": sat["LC_IncidentReporting"],
            "allEssentialRequirementsMet": all_essential,
            "hasKnownExploitedVuln": has_known_exploited,
            "hasUnpatchedCriticalVuln": has_unpatched_critical,
            "expectedLifetimeYears": life_years,
            "supportPeriodYears": support_years,
            "productCategory": category,
        }
        return {"facts": facts, "requirements": reqs, "derivedFlags": flags}

# ----------------------------------------------------------------------------- doc reading
def read_doc(path):
    """Return plain text. .txt direct; .docx/.pdf best-effort if libs available."""
    low = path.lower()
    if low.endswith(".txt"):
        return open(path, encoding="utf-8", errors="replace").read()
    if low.endswith(".docx"):
        try:
            import docx  # python-docx
            return "\n".join(p.text for p in docx.Document(path).paragraphs)
        except Exception as e:
            print(f"  [warn] cannot read {os.path.basename(path)} ({e}); install python-docx or paste as .txt")
            return ""
    if low.endswith(".pdf"):
        try:
            from pypdf import PdfReader
            return "\n".join((pg.extract_text() or "") for pg in PdfReader(path).pages)
        except Exception as e:
            print(f"  [warn] cannot read {os.path.basename(path)} ({e}); install pypdf or paste as .txt")
            return ""
    return open(path, encoding="utf-8", errors="replace").read()

# ----------------------------------------------------------------------------- extract pass
def extract_all(extractor):
    os.makedirs(REVIEW_DIR, exist_ok=True)
    if not os.path.isdir(DOCS_DIR):
        raise SystemExit(f"docs dir not found: {DOCS_DIR}")
    files = [f for f in os.listdir(DOCS_DIR) if f.lower().endswith((".txt", ".docx", ".pdf"))]
    if not files:
        raise SystemExit(f"no .txt/.docx/.pdf files in {DOCS_DIR}")
    reviews = []
    for fn in sorted(files):
        name = os.path.splitext(fn)[0]
        text = read_doc(os.path.join(DOCS_DIR, fn))
        if not text.strip():
            print(f"  [skip] {fn}: no readable text extracted (not writing a review for it)")
            continue
        ev = extractor.extract(text, fn)
        review = {
            "product": name, "source": fn, "extractedAt": datetime.now().isoformat(timespec="seconds"),
            "extractor": extractor.method,
            "facts": ev["facts"], "requirements": list(ev["requirements"].values()),
            "derivedFlags": ev["derivedFlags"],
            "assessment": {"assessorName": None, "status": "draft", "notes": None, "decisionOverride": None},
        }
        path = os.path.join(REVIEW_DIR, f"{name}.review.json")
        json.dump(review, open(path, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
        reviews.append(review)
        unmet = [r["id"] for r in review["requirements"] if not r["satisfied"]]
        print(f"  {name:16} flags: essentialMet={review['derivedFlags']['allEssentialRequirementsMet']} "
              f"SBOM={review['derivedFlags']['hasSBOMEvidence']} "
              f"knownExploit={review['derivedFlags']['hasKnownExploitedVuln']} "
              f"life/support={review['derivedFlags']['expectedLifetimeYears']}/{review['derivedFlags']['supportPeriodYears']} "
              f"| needs-confirm: {len(unmet)}")
    print(f"\nReview files written to: {REVIEW_DIR}")
    print("Edit them (set requirement.status to 'confirmed'/'rejected', fix values, add assessorName),")
    print("then run with --confirmed to treat them as assessor-signed.")
    return reviews

# ----------------------------------------------------------------------------- reasoning pass
def recompute_flags(rv):
    """Rebuild the v5 decision flags from the (possibly human-edited) review.
    status 'confirmed' -> met=True, 'rejected' -> met=False, else use the extracted value.
    This is what makes the human-confirm step actually drive the decision."""
    byid = {r["id"]: r for r in rv.get("requirements", [])}
    def eff(rid):
        r = byid.get(rid)
        if not r: return False
        st = r.get("status")
        if st == "confirmed": return True
        if st == "rejected":  return False
        return bool(r.get("satisfied"))
    f = rv.get("facts", {})
    return {
        "hasSBOMEvidence": eff("VU_SBOM"),
        "hasTechDocEvidence": eff("LC_TechnicalDocumentation"),
        "hasVulnHandlingEvidence": (eff("VU_Remediate") or eff("VU_CVDPolicy") or eff("VU_DisclosePatched")),
        "hasIncidentReportingEvidence": eff("LC_IncidentReporting"),
        "allEssentialRequirementsMet": all(eff(k) for k in ESSENTIAL),
        "hasKnownExploitedVuln": bool(f.get("hasKnownExploitedVuln")),
        "hasUnpatchedCriticalVuln": bool(f.get("hasUnpatchedCriticalVuln")),
        "expectedLifetimeYears": f.get("expectedLifetimeYears"),
        "supportPeriodYears": f.get("supportPeriodYears"),
        "productCategory": f.get("productCategory"),
    }

def load_reviews():
    out = []
    if os.path.isdir(REVIEW_DIR):
        for fn in sorted(os.listdir(REVIEW_DIR)):
            if fn.endswith(".review.json"):
                out.append(json.load(open(os.path.join(REVIEW_DIR, fn), encoding="utf-8")))
    return out

def assess(confirmed):
    try:
        from owlready2 import get_ontology, sync_reasoner_pellet
    except ImportError:
        raise SystemExit("owlready2 not installed. Run `py -m pip install owlready2` (and have Java on PATH), "
                         "or use --extract-only.")
    reviews = load_reviews() or extract_all(KeywordExtractor())
    onto = get_ontology(ONTO_PATH).load()

    def setd(ind, prop, val):
        if val is not None: setattr(ind, prop, [val])

    created = []
    for rv in reviews:
        name = rv["product"]; f = recompute_flags(rv)   # honour human edits in the review JSON
        p = onto.ProductWithDigitalElements(name)
        for k in ("hasSBOMEvidence","hasTechDocEvidence","hasVulnHandlingEvidence",
                  "hasIncidentReportingEvidence","allEssentialRequirementsMet",
                  "hasKnownExploitedVuln","hasUnpatchedCriticalVuln"):
            setd(p, k, bool(f.get(k)))
        setd(p, "expectedLifetimeYears", f.get("expectedLifetimeYears"))
        setd(p, "supportPeriodYears", f.get("supportPeriodYears"))
        setd(p, "productCategory", f.get("productCategory"))
        setd(p, "maxCvssBaseScore", rv["facts"].get("maxCvssBaseScore"))

        # provenance: one Evidence individual per requirement, linked to the v5 requirement individual
        for i, r in enumerate(rv["requirements"]):
            ev = onto.Evidence(f"{name}_ev_{r['id']}")
            setd(ev, "sourceDocument", rv["source"])
            setd(ev, "sourceLocator", r.get("locator"))
            setd(ev, "extractionMethod", r.get("method"))
            setd(ev, "confidence", float(r.get("confidence") or 0.0))
            setd(ev, "evidenceStatus", r.get("status"))
            req_ind = getattr(onto, r["id"], None)
            if req_ind is not None:
                ev.evidenceForRequirement = [req_ind]
                if r["satisfied"]:
                    p.satisfiesRequirement.append(req_ind)
            p.hasEvidence.append(ev)

        # assessment record
        a = rv.get("assessment", {})
        rec = onto.AssessmentRecord(f"{name}_assessment")
        setd(rec, "assessorName", a.get("assessorName"))
        setd(rec, "assessmentStatus", "confirmed" if confirmed else (a.get("status") or "draft"))
        setd(rec, "assessedOn", datetime.now().date())
        setd(rec, "decisionOverride", a.get("decisionOverride"))
        setd(rec, "reviewNotes", a.get("notes"))
        p.hasAssessment = [rec]
        created.append(p)

    print("Running Pellet reasoner...")
    with onto:
        sync_reasoner_pellet(infer_property_values=True, infer_data_property_values=True)
    print("Reasoning done.\n")

    results = []
    for p in created:
        decisions = [d.name for d in getattr(p, "decision", [])]
        banned = any("Banned" in d for d in decisions)
        granted = any("Granted" in d for d in decisions)
        final = "BannedFromMarket" if banned else ("DoC_Granted" if granted else "AssessmentPending")
        res = {
            "product": p.name,
            "finalDecision": final,
            "provisional": not confirmed,
            "decisionsRaw": decisions,
            "reasons": [r.name for r in getattr(p, "hasReason", [])],
            "remediation": [r.name for r in getattr(p, "hasRemediationPath", [])],
            "conformityRoute": list(getattr(p, "conformityAssessmentRoute", [])),
            "requiresNotifiedBody": list(getattr(p, "requiresNotifiedBody", [])),
            "productClasses": [c.name for c in p.is_a if hasattr(c, "name")],
            "satisfiedRequirements": [r.name for r in getattr(p, "satisfiesRequirement", [])],
        }
        results.append(res)
        tag = "PROVISIONAL" if not confirmed else "CONFIRMED"
        print(f"[{tag}] {p.name}: {final}  reasons={res['reasons']}  remediation={res['remediation']}")

    json.dump(results, open(OUT_JSON, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
    print(f"\nJSON results -> {OUT_JSON}")
    write_pdf(results, confirmed)
    return results

# ----------------------------------------------------------------------------- PDF (optional)
def write_pdf(results, confirmed):
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.pdfgen import canvas
    except ImportError:
        print("[info] reportlab not installed; skipping PDF (JSON written). `py -m pip install reportlab` to enable.")
        return
    c = canvas.Canvas(OUT_PDF, pagesize=A4); w, h = A4; m = 40; y = h - 50
    def line(txt, font="Helvetica", size=10, gap=14):
        nonlocal y
        c.setFont(font, size)
        for raw in str(txt).split("\n"):
            for chunk in (textwrap.wrap(raw, 100) or [""]):
                if y < 60: c.showPage(); y = h - 50; c.setFont(font, size)
                c.drawString(m, y, chunk); y -= gap
    c.setFont("Helvetica-Bold", 15); c.drawString(m, y, "OntoCRA v5 Compliance Report"); y -= 22
    line(f"Generated {datetime.now():%Y-%m-%d %H:%M}  |  {'CONFIRMED' if confirmed else 'PROVISIONAL (pending assessor confirmation)'}")
    y -= 6
    for r in results:
        if y < 120: c.showPage(); y = h - 50
        line(f"Product: {r['product']}", "Helvetica-Bold", 12, 18)
        line(f"Decision: {r['finalDecision']}", "Helvetica-Bold", 10)
        line(f"Reasons: {', '.join(r['reasons']) or 'None'}")
        line(f"Remediation: {', '.join(r['remediation']) or 'None'}")
        line(f"Product class: {', '.join(r['productClasses'])}")
        line(f"Conformity route: {', '.join(r['conformityRoute'])}  |  Notified body: {r['requiresNotifiedBody']}")
        line(f"Requirements satisfied: {len(r['satisfiedRequirements'])}")
        y -= 8
    c.save(); print(f"PDF report -> {OUT_PDF}")

# ----------------------------------------------------------------------------- main
if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="OntoCRA v5 pipeline")
    ap.add_argument("--extract-only", action="store_true", help="extraction + review JSON only (no owlready2/Java)")
    ap.add_argument("--confirmed", action="store_true", help="treat review JSONs as assessor-confirmed (final, not provisional)")
    args = ap.parse_args()
    print(f"Ontology: {ONTO_PATH}\nDocs:     {DOCS_DIR}\n")
    if args.extract_only:
        extract_all(KeywordExtractor())
    else:
        assess(confirmed=args.confirmed)
