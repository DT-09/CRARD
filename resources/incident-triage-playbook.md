# Product Vulnerability Triage Playbook — Working Template

> Internal operational aid. It does not make legal determinations or replace the manufacturer's incident-response plan.

## 1. Intake
Record case ID, received time (UTC), source, CVE/advisory identifiers, reporter, affected product, component, component version and initial description.

## 2. Evidence preservation
- Preserve original advisory and source URL.
- Record retrieval timestamp and source revision where available.
- Preserve SBOM filename, format, hash and generation date.
- Record product build, configuration and deployment context.
- Keep a change history; do not overwrite prior decisions.

## 3. Component correlation
- Normalize package URL (purl), CPE and supplier identifiers.
- Compare exact component name, ecosystem, version and affected-version range.
- Record whether match is exact, approximate or unresolved.
- A name-only or CVE-only match is not confirmation of product impact.

## 4. Applicability investigation
Assess affected version, configuration, code path, reachability, exposure, mitigations, exploit evidence and vendor guidance. Mark each item confirmed, not confirmed or unknown. Explain evidence and gaps.

## 5. Exploitation and incident evidence
Record whether exploitation is publicly known, observed in the customer's environment, or not established. Distinguish a vulnerability from an incident affecting product security. Preserve evidence and confidence level.

## 6. Regulatory escalation
Escalate promptly to the manufacturer's designated product-security lead and legal/compliance contact. The manufacturer, with qualified advice, determines whether Article 14 applies and owns statutory decisions. Record decision maker, rationale, timestamp and next deadline. Never wait for the next routine scan when a credible urgent signal arrives.

## 7. Closure
Record remediation, customer communications, advisory/publication status, lessons learned, residual risk, approvals and evidence retention location.

## Required case fields
Case ID | Product | Component | Version | Advisory/CVE | Source | Match confidence | Affected range | Reachability | Exploit evidence | Product impact | Decision | Rationale | Reviewer | Approval timestamp | Escalation timestamp | Next action | Closure evidence.