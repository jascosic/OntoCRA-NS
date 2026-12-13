#!/usr/bin/env python3
"""
OntoCRA v5 — reasoner verification harness.

Run this on a machine with:
  - owlready2   (pip install owlready2)
  - a Java runtime on PATH (Pellet is invoked by owlready2)

It creates several test products, sets the closed-world decision flags, runs
Pellet over the SWRL rules, and prints the inferred decision / reasons /
remediation / conformity route. Expected outcomes are asserted so you can see
at a glance whether the rule set behaves.

NOTE: v5 uses a closed-world convention — the boolean flags below are what the
evidence/assessment layer asserts after human confirmation. The reasoner cannot
infer the ABSENCE of evidence on its own; it reasons over the asserted flags.
"""
from owlready2 import get_ontology, sync_reasoner_pellet

ONTO = "OntoCRA_v5.owl"   # adjust path if needed

onto = get_ontology(ONTO).load()

def product(name, **flags):
    p = onto.ProductWithDigitalElements(name)
    # all flags are single-valued booleans/ints/strings in owlready2 list form
    for k, v in flags.items():
        setattr(p, k, [v])
    return p

# --- Test cases: (name, flags, expected decision substring, expected reason substring) ---
# A) fully compliant, long lifetime -> DoC granted
product("T_Compliant_Long",
        hasSBOMEvidence=True, hasTechDocEvidence=True, hasVulnHandlingEvidence=True,
        hasIncidentReportingEvidence=True, allEssentialRequirementsMet=True,
        hasKnownExploitedVuln=False, hasUnpatchedCriticalVuln=False,
        expectedLifetimeYears=8, supportPeriodYears=8, productCategory="importantII")

# B) all evidence present BUT a known exploited vuln -> must be BANNED (ban beats grant)
product("T_Exploited",
        hasSBOMEvidence=True, hasTechDocEvidence=True, hasVulnHandlingEvidence=True,
        hasIncidentReportingEvidence=True, allEssentialRequirementsMet=True,
        hasKnownExploitedVuln=True, hasUnpatchedCriticalVuln=False,
        expectedLifetimeYears=8, supportPeriodYears=8, productCategory="critical")

# C) missing SBOM -> BANNED + remediation to provide SBOM
product("T_NoSBOM",
        hasSBOMEvidence=False, hasTechDocEvidence=True, hasVulnHandlingEvidence=True,
        hasIncidentReportingEvidence=True, allEssentialRequirementsMet=True,
        hasKnownExploitedVuln=False, hasUnpatchedCriticalVuln=False,
        expectedLifetimeYears=8, supportPeriodYears=8, productCategory="default")

# D) long lifetime but support < 5 -> BANNED insufficient support
product("T_ShortSupport",
        hasSBOMEvidence=True, hasTechDocEvidence=True, hasVulnHandlingEvidence=True,
        hasIncidentReportingEvidence=True, allEssentialRequirementsMet=True,
        hasKnownExploitedVuln=False, hasUnpatchedCriticalVuln=False,
        expectedLifetimeYears=8, supportPeriodYears=3, productCategory="importantI")

# E) essential requirements not met -> BANNED
product("T_EssentialGap",
        hasSBOMEvidence=True, hasTechDocEvidence=True, hasVulnHandlingEvidence=True,
        hasIncidentReportingEvidence=True, allEssentialRequirementsMet=False,
        hasKnownExploitedVuln=False, hasUnpatchedCriticalVuln=False,
        expectedLifetimeYears=8, supportPeriodYears=8, productCategory="default")

# (decision substring, reason substring, expected remediation substring or "" for none)
EXPECT = {
 "T_Compliant_Long": ("DoC_Granted",   "Reason_Compliant",                 ""),
 "T_Exploited":      ("BannedFromMarket","Reason_ExploitedVulnerability",  "Remediate_PatchKnownExploit"),
 "T_NoSBOM":         ("BannedFromMarket","Reason_MissingSBOM",             "Remediate_ProvideSBOM"),
 "T_ShortSupport":   ("BannedFromMarket","Reason_InsufficientSupport",     "Remediate_ExtendSupportPeriod"),
 "T_EssentialGap":   ("BannedFromMarket","Reason_EssentialRequirementNotMet","Remediate_MeetEssentialRequirements"),
}

print("Running Pellet reasoner (requires Java)...")
with onto:
    sync_reasoner_pellet(infer_property_values=True, infer_data_property_values=True)
print("Reasoning done.\n")

ok = 0
for p in onto.ProductWithDigitalElements.instances():
    if not p.name.startswith("T_"):
        continue
    decisions = [d.name for d in getattr(p, "decision", [])]
    reasons   = [r.name for r in getattr(p, "hasReason", [])]
    remed     = [r.name for r in getattr(p, "hasRemediationPath", [])]
    route     = list(getattr(p, "conformityAssessmentRoute", []))
    nb        = list(getattr(p, "requiresNotifiedBody", []))
    classes   = [c.name for c in p.is_a if hasattr(c, "name")]

    exp_dec, exp_reason, exp_remed = EXPECT.get(p.name, ("?", "?", ""))
    dec_ok = any(exp_dec in d for d in decisions)
    reason_ok = any(exp_reason in r for r in reasons)
    remed_ok = (exp_remed == "") or any(exp_remed in r for r in remed)
    status = "PASS" if (dec_ok and reason_ok and remed_ok) else "CHECK"
    if dec_ok and reason_ok and remed_ok:
        ok += 1

    print(f"[{status}] {p.name}")
    print(f"    decision   : {decisions}")
    print(f"    reasons    : {reasons}")
    print(f"    remediation: {remed}")
    print(f"    route/NB   : {route} / {nb}")
    print(f"    classes    : {classes}")
    print(f"    expected   : {exp_dec} + {exp_reason}" + (f" + {exp_remed}" if exp_remed else "") + "\n")

print(f"{ok}/{len(EXPECT)} test cases matched expectations.")
print("If a BANNED product also shows DoC_Granted, the grant guards need review "
      "(it should not happen because grant rules require the negative flags to be false).")
