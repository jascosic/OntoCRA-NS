OntoCRA-NS
A Neuro-Symbolic Framework for Explainable and Auditable Cybersecurity Compliance Aligned with EU CRA / NIS2 / AI Act Requirements

🚀 Overview

OntoCRA-NS is a neuro-symbolic compliance-assessment framework that integrates:

Symbolic reasoning (OWL2 ontology + SWRL rules + Pellet)

Neural evidence extraction (LLM-based or lightweight NLP)

CRA/NIS2/AI Act regulatory semantics

The framework provides explainable, auditable, and legally interpretable cybersecurity-compliance decisions for Products with Digital Elements (PDE) defined in the EU Cyber Resilience Act (CRA).

It supports automated compliance evaluation using:

✔ Technical documentation
✔ SBOMs
✔ Vulnerability reports
✔ Post-market obligations
✔ Secure development evidence

and produces:

Declaration of Conformity (DoC)

or

Banned From Market

with human-readable explanations.

🧠 What OntoCRA-NS Does

OntoCRA-NS performs the following workflow:

Ingest product documentation (TXT / PDF → TXT)

Neural extraction parses evidence related to CRA requirements

Ontology adapter converts extracted evidence into instances in the OntoCRA ontology

Pellet reasoner evaluates SWRL rules

Compliance decision is generated

Human-readable explanations are provided

Auditor may add feedback, closing the neuro-symbolic loop

🏛️ Regulations Covered

Cyber Resilience Act (CRA)

NIS2 Directive

EU AI Act (high-risk AI transparency requirements)

Supports alignment with EUCC and CERT-EU best practices

📂 Repository Structure
OntoCRA-NS/
│
├── ontology/
│   ├── OntoCRA_holistic_with_rules_v3.owl   ← core ontology (OWL/SWRL)
│   └── README_ontology.md                    ← optional
│
├── poc/
│   ├── run_ontocra_ns_poc.py                 ← standard PoC evaluator
│   ├── Phi2Mini.py                           ← example neural extractor
│   └── utils/                                ← optional helper
│
├── examples/
│   ├── technical_documentation.txt           ← sample CRA TD input
│   ├── product_usecase1.txt
│   └── product_usecase2.txt
│
├── docs/
│   ├── architecture.png
│   ├── flow_neuro_symbolic.png
│   ├── ontotra_diagram.png
│   └── presentation_slides/                  ← optional
│
├── LICENSE                                   ← MIT License
├── CITATION.cff                              ← makes repo citable (DOI)
├── README.md                                  ← this file
└── .gitignore

🧩 Architecture

The OntoCRA-NS framework uses a 5-layer neuro-symbolic architecture:

[Input Layer] → [Neural Layer] → [Ontology Adapter] → 
[Symbolic Reasoning Layer] → [Explainable Output Layer]

🔸 1. Input Layer

Technical documentation

SBOM (CycloneDX / SPDX)

Vulnerability reports (CVE / CISA KEV)

Support lifecycle declarations

🔸 2. Neural Extraction Layer

Extracts CRA-relevant evidence, including:

SBOM presence

Technical documentation

Secure design

Secure update mechanisms

Risk assessment

Vulnerability handling

Support period & obligations

This can use:

Small LLMs (Phi-3, Llama, Mistral)

Custom NER models

Rule-based extraction

🔸 3. Ontology Adapter Layer

Maps extracted evidence to ontology individuals using:

OWLready2

Auto-class creation if missing

Data/object property assignment

🔸 4. Symbolic Reasoning Layer

Using:

OWL2

SWRL executable rules

Pellet reasoner (via OWLready2)

This layer produces:

DoC_Granted_Decision

BannedFromMarket_Decision

and the associated Reason individuals.

🔸 5. Explainable Output Layer

Outputs:

Compliance decision

Structured reasons

Exportable CSV/JSON

Human audit trail

🔍 Example Output
Product: CyReA
Decision: DoC_Granted_Decision
Reason: Reason_Compliant

Explanation:
Product fulfills CRA essential and vulnerability requirements.


or

Product: CAC
Decision: BannedFromMarket_Decision
Reason: Reason_ExploitedVulnerability

Explanation:
Product contains Known Exploited Vulnerability (CVE-2024-XXXX).

🔧 How to Run the PoC

Install dependencies:

pip install owlready2
pip install transformers torch  #only if using neural model


Run the script:

python poc/run_ontocra_ns_poc.py


(Optional) Run the neural extractor version:

python poc/Phi2Mini.py


Check outcomes in console and generated .csv.

🔬 Use Cases

OntoCRA-NS can be applied to:

CRA compliance pre-assessment

Automated DoC generation

Supplier and supply-chain cybersecurity evaluation

Secure update lifecycle verification

Vulnerability management

EUCC readiness checks

NIS2 governance maturity assessment

Technical documentation validation

📘 Academic Citation
Cosic, J. (2025). OntoCRA-NS: A Neuro-Symbolic Framework for 
Explainable and Auditable Cybersecurity Compliance 
Aligned with EU Regulatory Frameworks.
https://github.com/<username>/OntoCRA-NS


(Replace with Zenodo DOI once you generate it.)

📜 License

This project is licensed under the MIT License.
You are free to use, modify, and integrate it into commercial and research tools.

🙏 Acknowledgments

OntoCRA-NS research has been developed in the context of EU-funded projects related to cybersecurity compliance automation and risk-based governance.

💬 Contact

For questions, collaboration, or integration:

Open an Issue on GitHub

Or contact the main author (email in your IEEE paper)
