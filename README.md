# OntoCRA-NS

**A Neuro-Symbolic Framework for Explainable and Auditable Cybersecurity Compliance aligned with EU CRA / NIS2 / AI Act requirements.**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
<!-- After your first Zenodo release, replace the line below with the real badge:
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.XXXXXXX.svg)](https://doi.org/10.5281/zenodo.XXXXXXX) -->
[![DOI](https://img.shields.io/badge/DOI-pending-lightgrey.svg)](#citation)

> **Status: research proof-of-concept.** OntoCRA-NS demonstrates how regulatory-compliance
> decisions for Products with Digital Elements (PDE) can be made *explainable* and *auditable*
> by combining a formal OWL/SWRL ontology with an evidence-extraction front end. It is intended
> as a reference implementation and a basis for discussion, not as a certified compliance tool.

---

## Overview

OntoCRA-NS turns a product's technical documentation into a transparent, rule-based compliance
decision. It couples two layers:

- **Symbolic layer** — an OWL 2 ontology of CRA concepts with **7 SWRL rules**, evaluated by the
  Pellet reasoner (via OWLready2), producing either a `DoC_Granted_Decision` or a
  `BannedFromMarket_Decision` together with explicit `Reason` individuals.
- **Evidence-extraction layer** — converts free-text technical documentation into ontology
  individuals. In this proof-of-concept the extractor is a **lightweight keyword matcher**; the
  architecture is designed so it can be replaced by a small LLM or a trained NER model
  (hence "neuro-symbolic"). See [Current limitations](#current-limitations) for what this means today.

The value proposition is **explainability**: unlike a black-box classifier, every decision is
traceable to the specific CRA evidence that triggered it, with a human-readable explanation and an
audit trail suitable for review by an assessor.

## Regulations modelled

- **Cyber Resilience Act (CRA)** — essential cybersecurity requirements, SBOM, vulnerability
  handling, secure updates, support period (Annex I / Annex V concepts).
- **NIS2 Directive** — governance and risk-management concepts.
- **EU AI Act** — high-risk transparency concepts (partial).

Alignment with EUCC and CERT-EU practice is a design goal, not a certified claim.

## Repository structure

```
OntoCRA-NS/
├── ontology/
│   └── OntoCRA_holistic_with_rules_v3.owl   # OWL 2 ontology (RDF/XML):
│                                             # 28 classes, 14 object properties,
│                                             # 11 datatype properties, 7 SWRL rules
│                                             # namespace: http://curium-project.eu/cra#
├── poc/
│   └── poc_V6.py                             # end-to-end evaluator (extract → reason → report)
├── docs/                                     # sample product technical-documentation files
│   ├── CyReA.txt                             #   compliant example (DoC granted)
│   ├── CAC.txt                               #   non-compliant example (known exploited CVEs)
│   ├── DEMF.txt
│   ├── DPMA.txt
│   ├── DPRA.txt
│   └── PSTV.txt
├── CITATION.cff                              # citation metadata (Zenodo-ready)
├── LICENSE                                   # MIT
└── README.md
```

## How it works

```
[ technical documentation (.txt) ]
            │
            ▼
[ evidence extraction ]      keyword matcher today; LLM/NER-ready
            │  →  { hasSBOM, hasTechnicalDocumentation, hasVulnerabilityHandlingProcess,
            │       hasSecureDesignProcess, hasRiskAssessment, hasSecureUpdateMechanism,
            │       supportPeriodYears }
            ▼
[ ontology adapter ]         creates a ProductWithDigitalElements individual + evidence individuals
            │
            ▼
[ Pellet reasoner (OWLready2) ]   evaluates the 7 SWRL rules
            │
            ▼
[ decision + reasons + explanation ]   DoC_Granted_Decision | BannedFromMarket_Decision  → PDF report
```

## Requirements

- Python ≥ 3.9
- [`owlready2`](https://owlready2.readthedocs.io/) — ontology handling and Pellet reasoning
- [`reportlab`](https://www.reportlab.com/) — PDF report generation
- A **Java runtime (JRE/JDK)** — Pellet is invoked by OWLready2 and requires Java on the PATH

> The keyword-based proof-of-concept does **not** require any ML libraries. `transformers` / `torch`
> are only needed if you implement the optional LLM-based extractor described in the roadmap.

## Quick start

```bash
pip install owlready2 reportlab
# ensure a Java runtime is installed and on PATH (e.g. `java -version`)

cd poc
python poc_V6.py
```

The script reads every `.txt` file in `docs/`, extracts evidence, runs the reasoner, prints each
product's decision + reasons + explanation to the console, and writes
`OntoCRA_NS_Compliance_Report.pdf`.

### Example output

```
Product: CyReA
Decision: DoC_Granted_Decision
Reason:   Reason_Compliant
Explanation: The product meets the modelled CRA essential and vulnerability requirements ...
```

## Current limitations

Transparency matters more than marketing for a compliance tool, so the gaps are stated plainly:

- **The extractor is keyword-based, not an LLM.** It detects presence/absence of evidence terms and
  a support-period figure. It does **not** yet parse CVE identifiers or Known-Exploited-Vulnerability
  status from text, so the "banned due to exploited vulnerability" path must currently be supplied as
  structured input rather than mined from prose.
- **Human review is required.** Decisions are a decision-support first pass, not a conformity verdict.
- **The PDF generator is minimal** and is being revised (date handling and the per-product heading).
- **Scope is illustrative.** The 7 SWRL rules cover core CRA logic, not the full regulation.

Contributions and issues addressing these points are welcome.

## Roadmap

- Replace the keyword extractor with a small LLM / NER evidence extractor.
- Wire in CVE + CISA KEV lookup for real vulnerability evidence.
- Expand SWRL rule coverage and add an explicit assessor sign-off / audit-trail record.
- Add a machine-readable (JSON/CSV) result export alongside the PDF.

## Citation

If you use OntoCRA-NS, please cite it. Citation metadata is in [`CITATION.cff`](CITATION.cff);
GitHub renders a "Cite this repository" button from it. A Zenodo DOI will be minted on the first
tagged release (see the repository's release notes) and added here.

```
Cosic, J. (2026). OntoCRA-NS: A Neuro-Symbolic Framework for Explainable and Auditable
Cybersecurity Compliance aligned with EU Regulatory Frameworks. https://github.com/jascosic/OntoCRA-NS
```

## License

Released under the [MIT License](LICENSE) — free to use, modify, and integrate into commercial and
research tools, with attribution.

## Acknowledgments

Developed in the context of EU-funded work on cybersecurity-compliance automation and risk-based
governance. OntoCRA-NS builds on a longer line of work by the author on digital chain of custody and
evidence integrity.
