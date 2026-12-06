import os
import re
import json
import textwrap
from datetime import datetime

from owlready2 import *
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

# ============================================
# CONFIGURATION
# ============================================
ONTO_PATH = "OntoCRA_holistic_with_rules_v3.owl"
DOCS_DIR = "docs"
PDF_OUTPUT = "OntoCRA_NS_Compliance_Report.pdf"

# ============================================
# 1. Load Ontology
# ============================================
print("Loading ontology...")
onto = get_ontology(ONTO_PATH).load()
print("Ontology loaded:", onto.base_iri)

# Helper: ensure a class exists, otherwise create it
def ensure_class(name: str):
    cls = getattr(onto, name, None)
    if cls is None:
        print(f"Class '{name}' missing in ontology. Creating dynamically.")
        with onto:
            cls = types.new_class(name, (Thing,))
    return cls

# ============================================
# 2. Lightweight Evidence Extractor (evidence layer)
# ============================================
def extract_evidence_from_text(text: str):
    """
    Lightweight keyword-based extractor that stands in for the neural layer.
    Replace with a small LLM or trained NER model for production use.
    """
    t = text.lower()

    has_sbom = "sbom" in t
    has_td = ("technical documentation" in t) or ("documentation" in t)
    has_vhp = ("vulnerability" in t) or ("disclosure" in t) or ("cvd" in t)
    has_secure_design = ("secure design" in t) or ("security by design" in t) or ("secure-by-design" in t)
    has_risk_assessment = "risk assessment" in t
    has_secure_update = ("update" in t) or ("patch" in t) or ("ota" in t) or ("firmware update" in t)

    # Simple support period detection
    support_years = 2
    if "5 years" in t or "five years" in t:
        support_years = 5
    elif "2 years" in t or "two years" in t:
        support_years = 2

    return {
        "hasSBOM": has_sbom,
        "hasTechnicalDocumentation": has_td,
        "hasVulnerabilityHandlingProcess": has_vhp,
        "hasSecureDesignProcess": has_secure_design,
        "hasRiskAssessment": has_risk_assessment,
        "hasSecureUpdateMechanism": has_secure_update,
        "supportPeriodYears": support_years,
    }

# ============================================
# 3. Populate Ontology with a Product Instance
# ============================================
def populate_ontology_for_product(name: str, evidence: dict):
    """
    Create a ProductWithDigitalElements individual and populate properties.
    """
    Product = ensure_class("ProductWithDigitalElements")
    SBOM = ensure_class("SBOM")
    TD = ensure_class("TechnicalDocumentation")
    VHP = ensure_class("VulnerabilityHandlingProcess")
    SDP = ensure_class("SecureDesignProcess")
    RA = ensure_class("RiskAssessment")
    SUM = ensure_class("SecureUpdateMechanism")

    product = Product(name)

    if evidence.get("hasSBOM"):
        product.hasSBOM = [SBOM(f"{name}_SBOM")]

    if evidence.get("hasTechnicalDocumentation"):
        product.hasTechnicalDocumentation = [TD(f"{name}_TD")]

    if evidence.get("hasVulnerabilityHandlingProcess"):
        product.hasVulnHandlingProcess = [VHP(f"{name}_VHP")]

    if evidence.get("hasSecureDesignProcess"):
        product.hasSecureDesignProcess = [SDP(f"{name}_SDP")]

    if evidence.get("hasRiskAssessment"):
        product.hasRiskAssessment = [RA(f"{name}_RA")]

    if evidence.get("hasSecureUpdateMechanism"):
        product.hasSecureUpdateMechanism = [SUM(f"{name}_SUM")]

    product.supportPeriodYears = [evidence.get("supportPeriodYears", 2)]

    return product

# ============================================
# 4. Generate Human-Readable Explanation
# ============================================
def generate_explanation(decision_list, reasons_list):
    if not decision_list:
        return (
            "No decision could be inferred by the reasoner.\n"
            "This typically indicates missing or incomplete CRA evidence, "
            "for example missing SBOM, technical documentation, secure update mechanism, "
            "or vulnerability handling process."
        )

    decision = decision_list[0].name

    reason_names = [r.name for r in reasons_list] if reasons_list else []

    if "DoC_Granted" in decision:
        return (
            "The product meets the modelled CRA essential and vulnerability requirements.\n"
            "All mandatory evidence (SBOM, technical documentation, vulnerability handling, "
            "and sufficient security update support) appears to be present according to the "
            "extracted documentation. A Declaration of Conformity can be issued, subject "
            "to human review."
        )

    if "BannedFromMarket" in decision:
        explanation = (
            "The product is considered non-compliant under the modelled CRA logic and is "
            "classified as 'Banned From Market'.\n"
            "Key contributing factors include:\n"
        )
        for r in reason_names:
            if "InsufficientSupport" in r:
                explanation += (
                    "- Insufficient post-market security update support compared to the "
                    "expected product lifetime.\n"
                )
            if "ExploitedVulnerability" in r:
                explanation += (
                    "- Presence of at least one known exploited vulnerability, which must "
                    "be remediated before market placement.\n"
                )
            if "MissingSBOM" in r:
                explanation += "- Missing SBOM, which is required by the CRA.\n"
            # Ontology reason is 'Reason_MissingTechnicalDocumentation';
            # match both the full name and the short form.
            if ("MissingTechnicalDocumentation" in r) or ("MissingTechDoc" in r):
                explanation += "- Missing or incomplete technical documentation.\n"
        return explanation

    # Fallback
    return "A decision was inferred, but no detailed explanation template is available for this case."

def normalize_result_keys(results):
    normalized = []
    for r in results:
        normalized.append({
            "product": r.get("product") or r.get("name") or r.get("tool") or "Unknown",
            "decision": r.get("decision", "None"),
            "reasons": r.get("reasons", []),
            "explanation": r.get("explanation", "No explanation available")
        })
    return normalized

# ============================================
# 5. PDF Report Generator
# ============================================
def generate_pdf_report(results, output_path):
    results = normalize_result_keys(results)

    c = canvas.Canvas(output_path, pagesize=A4)
    width, height = A4
    margin = 40
    wrap_width = 100          # characters per line before wrapping
    line_height = 14
    y = height - 50

    def new_page_if_needed(space_needed=line_height):
        nonlocal y
        if y < 60 + space_needed:
            c.showPage()
            y = height - 50

    def draw_line(text, font="Helvetica", size=10, gap=line_height):
        """Draw one logical line, wrapping long text and honouring embedded newlines."""
        nonlocal y
        c.setFont(font, size)
        for raw in str(text).split("\n"):
            for chunk in (textwrap.wrap(raw, wrap_width) or [""]):
                new_page_if_needed()
                c.drawString(margin, y, chunk)
                y -= gap

    # Title block
    c.setFont("Helvetica-Bold", 16)
    c.drawString(margin, y, "OntoCRA-NS Compliance Report")
    y -= 24
    c.setFont("Helvetica", 10)
    c.drawString(margin, y, f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M')}")
    y -= 24

    for item in results:
        # keep a product's header with at least its first lines on the same page
        new_page_if_needed(space_needed=4 * line_height)

        draw_line(f"Product: {item['product']}", font="Helvetica-Bold", size=12, gap=18)

        reasons = item["reasons"]
        reasons_str = ", ".join(reasons) if reasons else "None"

        draw_line(f"Decision: {item['decision']}", font="Helvetica-Bold", size=10)
        draw_line(f"Reasons: {reasons_str}")
        draw_line("Explanation:", font="Helvetica-Bold", size=10)
        draw_line(item["explanation"])
        y -= 10  # spacer between products

    c.save()
    print(f"PDF report saved to: {output_path}")


# ============================================
# 6. MAIN: Process all .txt files, run reasoning, report
# ============================================
if __name__ == "__main__":
    # Collect .txt product files
    if not os.path.isdir(DOCS_DIR):
        raise FileNotFoundError(f"docs directory '{DOCS_DIR}' not found. Please create it and put .txt files inside.")

    txt_files = [f for f in os.listdir(DOCS_DIR) if f.lower().endswith(".txt")]
    if not txt_files:
        raise FileNotFoundError(f"No .txt files found in '{DOCS_DIR}' directory.")

    print(f"\nFound {len(txt_files)} technical documentation files:")
    for f in txt_files:
        print("  -", f)

    # Process each file: extract evidence, populate ontology
    for fname in txt_files:
        product_name = os.path.splitext(fname)[0]
        fpath = os.path.join(DOCS_DIR, fname)

        print(f"\nProcessing product '{product_name}' from file '{fname}'...")
        with open(fpath, "r", encoding="utf-8") as fd:
            text = fd.read()

        evidence = extract_evidence_from_text(text)
        print("  Extracted evidence:", json.dumps(evidence, indent=2))

        populate_ontology_for_product(product_name, evidence)

    # Run reasoner (requires a Java runtime on PATH)
    print("\nRunning Pellet reasoner...")
    with onto:
        sync_reasoner_pellet(infer_property_values=True, infer_data_property_values=True)
    print("Pellet reasoning finished.\n")

    # Gather results
    results = []
    print("========== ONTOCRA-NS RESULTS ==========")
    for p in onto.ProductWithDigitalElements.instances():
        dec = list(getattr(p, "decision", []))
        reasons = list(getattr(p, "hasReason", []))

        dec_label = dec[0].name if dec else "None"
        reason_labels = [r.name for r in reasons] if reasons else []

        expl = generate_explanation(dec, reasons)

        print(f"\nProduct: {p.name}")
        print(f"Decision: {dec_label}")
        print(f"Reasons: {reason_labels if reason_labels else 'None'}")
        print("Explanation:")
        print(expl)

        results.append({
            "name": p.name,
            "decision": dec_label,
            "reasons": reason_labels,
            "explanation": expl,
        })

    # Generate PDF report
    generate_pdf_report(results, PDF_OUTPUT)
