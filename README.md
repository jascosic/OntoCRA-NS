# OntoCRA-NS
A Neuro-Symbolic Framework for Explainable and Auditable Cybersecurity Compliance Aligned with EU Regulatory Frameworks
# OntoCRA-NS  
### *A Neuro-Symbolic Framework for Explainable and Auditable Cybersecurity Compliance Aligned with EU Regulatory Frameworks*

![License](https://img.shields.io/badge/License-MIT-blue.svg)
![Ontology](https://img.shields.io/badge/Ontology-OWL2-green)
![Python](https://img.shields.io/badge/Python-3.10+-yellow)
![Reasoner](https://img.shields.io/badge/Reasoner-Pellet-orange)

---

## Overview

**OntoCRA-NS** is a hybrid **neuro-symbolic AI framework** designed to automate, explain, and audit cybersecurity compliance under the **EU Cyber Resilience Act (CRA)**, NIS2, and AI Act.

The framework integrates:

- **Neural Layer**  
  Extracts CRA-relevant evidence from unstructured product documentation (text files, SBOMs, tech docs).

- **Symbolic Layer (OntoCRA Ontology)**  
  OWL2 ontology containing formalized Essential Requirements (ER) & Vulnerability Requirements (VU), with SWRL rules.

- **Reasoning Engine (Pellet)**  
  Produces deterministic decisions consistent with CRA:
  - **Declaration of Conformity (DoC Granted)**
  - **Banned from Market**
  - **No Decision / Missing Evidence**

- **Explanation Generator**  
  Produces human-readable justification for each decision — supporting regulatory auditability.

---

## Architecture

![architecture](docs/architecture.png)

The architecture follows 4 layers:

1. **Input Layer** — Technical documentation, SBOM, penetration tests, vulnerability reports  
2. **Neural Extraction Layer** — AI/LLM or local model (Phi-2 Mini)  
3. **Ontology Adapter** — Transforms extracted evidence into OWL individuals  
4. **Symbolic Reasoner** — Runs SWRL rules and infers compliance  
5. **Human Review Layer** — Validation loop for regulatory use

---

## Repository Contents

| Folder | Description |
|--------|-------------|
| `/ontology` | OntoCRA OWL v3 ontology with SWRL rules |
| `/poc` | Python scripts demonstrating neuro-symbolic CRA compliance |
| `/docs` | Architecture diagrams and documentation |
| `/examples` | Sample product cases for testing |
| `LICENSE` | Open-source license |
| `CITATION.cff` | Citation instructions for researchers |

---

## How to Run the PoC

Install dependencies  
```bash
pip install owlready2 rdflib

Ensure Java is installed for Pellet:

java -version

Run the neuro-symbolic PoC script
python poc/run_ontocra_ns_poc.py

Output

Compliance decision

Human-readable justification

CSV export

Logs of extracted CRA evidence

📜 Ontology

The ontology encodes:

Essential Requirements (ER)

Secure design

Risk assessment

Technical documentation

SBOM presence

Update mechanisms

Vulnerability Requirements (VU)

Vulnerability handling

Coordinated disclosure

KEV (Known Exploited Vulnerabilities) constraints

Decisions

DoC_Granted

BannedFromMarket

NoDecision

The SWRL rules support automated inference.


