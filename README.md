# OntoCRA-NS

**A neuro-symbolic framework for explainable, auditable EU Cyber Resilience Act (CRA) conformity support.**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![DOI](https://img.shields.io/badge/DOI-pending-lightgrey.svg)](#citation)

> **Status: research proof-of-concept / decision-support tool.** OntoCRA-NS turns a product's
> technical documentation into a transparent, rule-based CRA readiness assessment, where every
> decision is traceable to the specific evidence that produced it. It is **not** a Declaration of
> Conformity, confers **no** presumption of conformity, and does **not** replace an accredited
> assessor's judgement.

---

## What it does

A product document goes in; an explainable, auditable CRA readiness assessment comes out.

```
[ technical documentation (.txt / .docx / .pdf) ]
        │
        ▼  evidence extraction (keyword today; LLM/NER-ready seam)
[ evidence + provenance ]   each fact: source document · line locator · snippet · confidence · method
        │
        ▼  human confirm   (assessor reviews / corrects a per-product review file)
[ OWL 2 ontology + SWRL rules ]  →  Pellet reasoner (via owlready2)
        │
        ▼
[ decision + reasons + remediation + conformity route ]
        │
        ▼
[ assessor report pack ]   traceability matrix · gap report · sign-off  (HTML + CSV + PDF)
```

The decision is one of **DoC can be granted**, **Banned from market** (a hard blocker such as a
known-exploited vulnerability, missing SBOM, or insufficient support period), or **Assessment
pending**. Every verdict points back to a line in the source document.

## Coverage (v5 ontology)

`ontology/OntoCRA_v5.owl` models the full **CRA Annex I** essential requirements:

- **Annex I Part I** — 14 essential (product-security) requirements, points (1) and (2)(a)–(m).
- **Annex I Part II** — 8 vulnerability-handling requirements.
- **Lifecycle / process** — technical documentation (Art. 31 / Annex VII), support period
  (Art. 13(8)), incident & vulnerability reporting readiness (Art. 14).
- **Product classification & conformity route** — default / important Class I / Class II / critical,
  with the indicative assessment route and notified-body flag inferred per class.

It ships as **26 requirement individuals, 28 SWRL rules** (grant, ban, remediation, classification,
routing), plus an **evidence-provenance model** and an **assessor sign-off / audit record**. The
grant rules are guarded so that a product with any blocker is never also granted (ban-over-grant
precedence).

> Regulatory mappings are the authors' interpretation of Regulation (EU) 2024/2847 and should be
> verified against the Official Journal text and the applicable harmonised standards (the EN 40000
> family was not yet cited in the Official Journal at the time of writing).

## Repository layout

```
OntoCRA-NS/
├── ontology/
│   └── OntoCRA_v5.owl                 # OWL 2 + SWRL, namespace http://curium-project.eu/cra#
├── poc/
│   ├── ontocra_v5_pipeline.py         # extract → provenance → confirm → reason → JSON/PDF
│   ├── ontocra_v5_report.py           # assessor report pack: traceability matrix + gap report + sign-off
│   └── test_v5_reasoner.py            # reasoner verification harness (5 test cases, incl. precedence)
├── examples/                          # sample product technical-documentation files
├── archive/
│   └── OntoCRA_holistic_with_rules_v3.owl   # earlier version, kept for reference
├── CITATION.cff
├── LICENSE                            # MIT
└── README.md
```

## Requirements

- **Python ≥ 3.9**
- **owlready2** — ontology handling + Pellet reasoning (`pip install owlready2`)
- **A Java runtime (JRE/JDK) on PATH** — Pellet is invoked by owlready2 (Temurin 17 or later;
  newer owlready2 builds may require Java 25)
- Optional: **reportlab** (PDF report), **python-docx** and **pypdf** (to read `.docx` / `.pdf` input)

```bash
pip install owlready2 reportlab python-docx pypdf
java -version   # confirm Java is installed and on PATH
```

## Quick start

```bash
# 1) verify the ontology + rules in a reasoner (recommended first step)
cd poc
python test_v5_reasoner.py            # expect: 5/5 test cases matched

# 2) run the pipeline over your documents
#    put product docs (.txt/.docx/.pdf) in a ./docs folder next to the scripts, then:
python ontocra_v5_pipeline.py --extract-only   # extraction + review JSON (no Java needed)
#    ...review/edit review/<product>.review.json (confirm/reject items, add assessorName)...
python ontocra_v5_pipeline.py                  # full run → ontocra_v5_results.json (+ PDF)   [PROVISIONAL]
python ontocra_v5_pipeline.py --confirmed      # after assessor sign-off → final

# 3) generate the assessor report pack
python ontocra_v5_report.py                    # → reports/index.html, per-product HTML + CSV
```

### The human-in-the-loop

Extraction is a first pass. A keyword *miss* is recorded as **needs confirmation** (not "proven
absent"), and unconfirmed evidence is treated conservatively, so the tool will not grant on
unverified input. The assessor opens the `review/<product>.review.json` file, sets each item's
`status` to `confirmed` or `rejected` (and may correct the extracted facts), and the decision is
recomputed from those edits on the next run. This is what makes it decision-support rather than an
automatic judge.

## How it works

- **Symbolic layer.** An OWL 2 ontology of CRA concepts with SWRL rules, evaluated by Pellet, that
  produces a `DoC_Granted_Decision` or `BannedFromMarket_Decision`, explicit `Reason` individuals,
  `RemediationAction` recommendations, and an inferred product class + conformity route.
- **Evidence layer.** Converts documentation into ontology facts with provenance. The current
  extractor is a lightweight keyword matcher; it implements an `EvidenceExtractor` interface so a
  small LLM / trained NER model can be dropped in without changing the rest of the pipeline
  (hence *neuro-symbolic*).
- **Reporting layer.** Renders the reasoner's output as a requirement → evidence → verdict
  traceability matrix, a gap report with remediation, and an assessor sign-off block — suitable as
  supporting material for a structured documentation review.

## Current limitations

Transparency matters more than marketing for a compliance tool, so the gaps are stated plainly:

- **The extractor is keyword-based.** It detects the presence of evidence terms; it cannot read
  negation (a sentence saying a property is *absent* may still match) and will miss requirements
  phrased in unusual ways. The human-confirm step exists precisely for this. An LLM/NER extractor is
  the planned upgrade.
- **Closed-world flags.** OWL cannot infer the absence of evidence, so the decision rules read
  boolean flags set by the evidence/assessment layer after confirmation.
- **It is decision-support, not a conformity verdict.** It does not issue a Declaration of
  Conformity and creates no legal obligation or presumption of conformity.
- **Scope is Annex I.** The rules model the Annex I essential and vulnerability-handling
  requirements plus support/documentation/reporting; they are not the whole regulation.

## Roadmap

- LLM / NER evidence extractor behind the existing seam.
- Live CVE + CISA KEV lookup for real vulnerability evidence.
- Finer-grained Part II gates and per-requirement remediation.
- Mapping to EN 40000 clauses once they are cited in the Official Journal.

## Citation

If you use OntoCRA-NS, please cite it. Citation metadata is in [`CITATION.cff`](CITATION.cff);
GitHub renders a "Cite this repository" button from it. A Zenodo DOI will be minted on the first
tagged release and added here.

```
Cosic, J. (2026). OntoCRA-NS: A Neuro-Symbolic Framework for Explainable and Auditable
Cybersecurity Compliance aligned with EU Regulatory Frameworks.
https://github.com/jascosic/ontocra-ns
```

## License

Released under the [MIT License](LICENSE) — free to use, modify, and integrate into commercial and
research tools, with attribution.

## Acknowledgments

Developed in the context of EU-funded work on cybersecurity-compliance automation and risk-based
governance. OntoCRA-NS builds on the author's earlier work on digital chain of custody and evidence
integrity.
