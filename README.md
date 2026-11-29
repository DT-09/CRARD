# CRA Reporting Desk

**A commercial service concept and local-first operational toolkit for product-security vulnerability reporting readiness.**

The public site is designed to convert a real manufacturer problem into a defined engagement: product/component visibility, evidence-led triage, reporting workflow preparation and monthly evidence.

## Repository contents

- `index.html` — commercial website, preliminary scope checker, service offer and inquiry flow.
- `casework.html` and `assets/casework.js` — browser-only Article 14 case-pack builder with event-specific milestone calculations, reviewer gates, evidence register and SHA-256 integrity digest. No case data is uploaded.
- `assets/` — responsive visual system and browser interactions.
- `resources/` — original disclosure, triage, notification-preparation and monthly evidence templates.
- `tools/sbom_triage.py` — local CycloneDX JSON to OSV candidate-finding utility with CISA KEV cross-reference.
- `engine/cra_casework.py` — local Article 14 case-pack generator with timezone-aware 24/72-hour milestones, event-specific final-report triggers, reviewer gates, evidence register and integrity hash.\n- `engine/casepack_verify.py` — independent verifier that detects changes to a generated case pack or its evidence register after creation.
- `tests/test_cra_casework.py` — deadline and case-pack tests.
- `tests/` — unit tests for SBOM parsing.
- `docs/` — commercial offer, launch checklist, operating boundaries and a source-linked competitive landscape with published price benchmarks.

## Current pilot offer

See [Article 14 Reporting Readiness Drill](docs/ARTICLE-14-READINESS-DRILL-OFFER.md) for the fixed-scope pilot specification, deliverables, acceptance criteria, delivery-hour cap, buyer qualification rules and mandatory delivery gates. The €2,400 fee is a hypothesis, not validated demand. Do not accept paid work until the qualified-reviewer, authorized-contracting, legal and data-handling gates are satisfied.

## Public product

- Website: https://crard.pages.dev/
- Article 14 case-pack builder: https://crard.pages.dev/casework
- Readiness check: https://crard.pages.dev/readiness

The case-pack builder is a local-first working tool. It does not submit to ENISA, determine legal reportability, monitor continuously or provide on-call coverage.

## Run the local triage utility

Python 3.10+; no third-party dependencies.

```bash
python -m unittest discover -s tests -v
python tools/sbom_triage.py path/to/bom.json --output triage-results.json
python -m unittest discover -s tests -p 'test_cra_casework.py' -v
python engine/cra_casework.py examples/demo-case.json --output demo-case-pack.json\npython engine/casepack_verify.py demo-case-pack.json
```

The tool queries OSV using component identifiers and versions, then cross-references returned vulnerability IDs against CISA's Known Exploited Vulnerabilities catalogue. It writes a JSON evidence file.

**Important:** candidate matches require human investigation. OSV matching is not proof that a product is affected. CISA KEV presence is an exploitation signal, not a legal reporting decision. The tool does not assess reachability, configuration, product impact, statutory reportability or deadline compliance. Package identifiers and versions are transmitted to OSV; obtain customer approval before processing confidential SBOMs.

## Publish the website

The site is static and can be hosted on GitHub Pages, Cloudflare Pages or another static host. For GitHub Pages, configure repository Settings → Pages → Build and deployment → Deploy from a branch → `main` / `/`. A Pages workflow can be added once the hosting target is enabled.

## Commercial readiness

The site presents a proposed €2,400 readiness engagement and managed-service pricing hypotheses. They are not validated market prices or evidence of current customers. See `docs/BUYER-OUTCOME-AND-PRICING.md` for the target buyer, acceptance criteria, additional customer benefits, unit economics and validation gates. See `docs/COMPETITIVE-LANDSCAPE.md` for published competitor offers, pricing evidence and the recommended Article 14 readiness-drill wedge.

Do not represent managed monitoring as operational until a qualified product-security lead, authorized contracting entity, service hours, escalation coverage, legal terms, data-processing arrangements and insurance have been established. This repository does not provide 24/7 coverage, an ENISA submission integration, a customer portal or a guarantee that statutory deadlines will never be missed. See [Operating Boundaries](docs/OPERATING-BOUNDARIES.md) and [Launch Checklist](docs/LAUNCH-CHECKLIST.md).

## Regulatory note

The Cyber Resilience Act is Regulation (EU) 2024/2847. The site and templates are general working materials, not legal advice, certification or official ENISA forms. Verify current legislation, Commission guidance and ENISA platform requirements before relying on them.
