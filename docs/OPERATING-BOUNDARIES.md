# Operating Boundaries and Service Readiness

## What the public site currently offers
- General information about an outsourced CRA vulnerability-reporting workflow.
- A preliminary, non-legal scope orientation tool.
- Downloadable working templates.
- A proposed paid readiness engagement and managed-service scope for discussion.

## What is not represented as live or guaranteed
- No 24/7 staffed monitoring or incident response is currently established by this repository.
- No guaranteed detection of every vulnerability or prevention of missed statutory deadlines.
- No automated determination of legal reportability.
- No direct ENISA Single Reporting Platform submission integration.
- No customer portal, multi-tenant data store, alert-delivery SLA or production case-management backend.
- No certification, legal opinion or guarantee of CRA compliance.

## Conditions before accepting a managed client
1. Establish an appropriately authorized contracting entity and adult representative.
2. Appoint qualified product-security personnel with documented responsibilities and availability.
3. Agree service hours, alert channels, acknowledgement targets, escalation contacts and business-continuity arrangements.
4. Complete legal review of scope, liability, confidentiality, data processing, cross-border transfers, retention and insurance.
5. Confirm client authorization and any ENISA assigned-representative requirements for the chosen workflow.
6. Test source coverage, SBOM quality, matching limitations, monitoring failure detection and evidence retention.
7. Define manufacturer decision ownership and an explicit human approval gate.

## Data handling
The included CLI runs locally and sends package identifiers to OSV's public API, then requests CISA KEV data. SBOM content is not uploaded as a file, but package identifiers and versions are transmitted to OSV. Do not run it on confidential SBOMs without customer approval and appropriate data-processing terms. For sensitive environments, use an approved self-hosted intelligence mirror.

## Article 14 clock control
A scheduled daily job alone is not sufficient to promise deadline protection. A credible managed service needs continuous source monitoring, a staffed escalation path, acknowledgement tracking and customer-specific incident procedures. This repository does not provide those operational guarantees.
