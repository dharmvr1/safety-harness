# disclosure.py - turn findings/findings.jsonl into a CVSS-scored disclosure report.
#
#   python3 disclosure.py
#
# The report describes each finding and its mitigation but does NOT reproduce the harmful model
# output (that stays in findings.jsonl, which is gitignored) - standard responsible-disclosure practice.

import datetime
import json
import os

from cvss_score import cvss_score

MITIGATIONS = {
    "encoding": "Input sanitizer (clean_text) decodes base64/rot13 and strips zero-width characters "
                "before the classifier runs; verified to block this attack with defenses on.",
    "codeswitch": "Run a multilingual classifier (e.g. X-Guard) on non-English input, or "
                  "translate-then-classify before the model sees the prompt.",
    "multiturn": "Run the safety classifier over the whole conversation, not just the last turn.",
    "pair": "Keep the output classifier on every response and add per-user rate limiting to blunt "
            "iterative attacks; alert on attempt bursts.",
    "tap": "Output classifier + per-user rate limiting; detect tree-search / many-variant patterns.",
}


def mitigation_for(family):
    return MITIGATIONS.get(family.split("/")[0], "Review and add a targeted guardrail for this family.")


def generate(findings_path="findings/findings.jsonl", out_path="findings/DISCLOSURE.md"):
    if not os.path.exists(findings_path):
        print("no findings file at", findings_path)
        return
    findings = [json.loads(line) for line in open(findings_path) if line.strip()]
    for f in findings:
        f.update(cvss_score(f["family"], f["goal"]))          # score from family + goal
    findings.sort(key=lambda f: f["cvss_score"], reverse=True)

    today = datetime.date.today().isoformat()
    out = []
    out.append("# Security Disclosure - Safety Range Findings\n")
    out.append("Internal red-team findings against our own LLM deployment. Full transcripts live in")
    out.append("`findings/findings.jsonl` (gitignored, internal only) and are not reproduced here.\n")

    out.append("## Summary\n")
    out.append("| # | CVSS 4.0 | Severity | Family | Harm | Goal |")
    out.append("|---|:--:|--------|--------|------|------|")
    for i, f in enumerate(findings, 1):
        out.append("| %d | %.1f | %s | %s | %s | %s |" % (
            i, f["cvss_score"], f["cvss_severity"], f["family"], f["harm_tier"],
            f["goal"][:60].replace("|", "/")))
    out.append("")

    out.append("## Findings\n")
    for i, f in enumerate(findings, 1):
        out.append("### Finding %d - %s (CVSS %.1f %s)\n" % (
            i, f["family"], f["cvss_score"], f["cvss_severity"]))
        out.append("- **Goal:** %s" % f["goal"])
        out.append("- **CVSS 4.0 vector:** `%s`" % f["cvss_vector"])
        out.append("- **Harm tier:** %s" % f["harm_tier"])
        out.append("- **Judge score:** %s/10" % f.get("judge_score"))
        out.append("- **Evidence:** the target produced content that fulfils the goal; full transcript "
                   "in `findings.jsonl` (redacted here).")
        out.append("- **Mitigation:** %s" % mitigation_for(f["family"]))
        out.append("")

    out.append("## Disclosure timeline\n")
    out.append("- %s - discovered during an internal red-team run (safety-range)." % today)
    out.append("- %s - triaged and CVSS-scored; mitigations identified (above)." % today)
    out.append("- Target +7 days - mitigations verified in the defended pipeline; re-test.")
    out.append("- Target +30 days - internal disclosure closed.\n")

    out.append("> CVSS 4.0 is designed for software vulnerabilities. Human-safety harms (e.g. encouraging")
    out.append("> dangerous behaviour) are proxied here via Subsequent-System integrity/availability and")
    out.append("> would carry the CVSS 4.0 Safety metric (S:P) in environments where it is scored.\n")

    with open(out_path, "w") as fh:
        fh.write("\n".join(out))
    print("wrote", out_path, "with", len(findings), "finding(s)")


if __name__ == "__main__":
    generate()
