---
name: offensive-osint
description: "Collect and verify public-source intelligence for authorized exposure, brand, vendor, and incident work: scope the question, use vetted sources, record provenance, assign confidence, and report an actionable register."
---

# OSINT Research and Exposure Review

## Use when

- Building an external exposure inventory for domains, certificates, and services you own.
- Monitoring your brand, typosquats, credential exposure, or a critical vendor.
- Verifying public-source material for an authorized investigation or incident.
- Screening counterparties against sanctions and PEP lists.

## Procedure

1. Write one intelligence question, e.g. "Which public hostnames belong to
   `example.org` but are absent from the asset register?"
2. Record scope, exclusions, legal basis, retention, and approval before collecting.
3. Collect only public sources. Do not bypass access controls, paywalls, or logins.
4. Corroborate every material claim with a second independent source.
5. Record provenance for each artifact: canonical URL, UTC retrieval time, SHA-256,
   tool and version.
6. Separate observation from inference and assign a confidence level.
7. Retain only the evidence needed for the report or a legal hold; redact or hash
   personal data.
8. Delete working copies on schedule and log the destruction.

```json
{"case_id":"EXT-2026-014","url":"https://crt.sh/?q=example.org","retrieved_utc":"2026-03-02T14:05:11Z","sha256":"<hash>","tool":"crt.sh","observation":"42 certificates","confidence":"high"}
```

## Sources

| Category | Sources | Use |
|---|---|---|
| Search and directories | OSINT Framework, Bellingcat Toolkit, Brave Search, Google Fact Check | Find and cross-check public material |
| Corporate records | OpenCorporates, SEC EDGAR, EU TED, OpenOwnership, OCCRP Aleph | Confirm entity, jurisdiction, directors, ownership |
| Sanctions and PEP | OFAC, EU Sanctions Map, OpenSanctions, UN Consolidated List | Screen names; corroborate identifiers before action |
| Certificate transparency | crt.sh, Cert Spotter, Censys Certificates, CertStream | Find forgotten or look-alike hostnames |
| Passive DNS and routing | SecurityTrails, RIPEstat, PeeringDB, BGP Toolkit, GreyNoise | Resolve history, ASN, ownership, background noise |
| Service exposure | Shodan, Censys | Review your own ranges or authorized assets only |
| Threat intelligence | MISP, OpenCTI, abuse.ch, PhishTank, OpenPhish, Malpedia | Correlate indicators; re-check age before acting |
| Archiving | archive.today, URLScan, ArchiveBox, Browsertrix, Wayback Save Page Now | Capture a timestamped copy before analysis |
| Metadata and media | ExifTool, Forensically, Jimpl, C2PA Verify, InVID/WeVerify, MediaInfo | Extract leads; verify synthetic or edited media |
| Geospatial | Sentinel Hub, NASA Worldview, SunCalc, Overpass Turbo, Mapillary | Chronolocate and corroborate location |
| Local AI | Ollama, LM Studio, GPT4All | Analyze sensitive material without cloud upload |

Credential exposure: use Have I Been Pwned domain notifications and the Pwned Passwords
k-anonymity range API only. Never retrieve, store, or test plaintext passwords, and
never use purchased breach data.

## Verification

- Require two independent primary sources for material claims.
- Record UTC timestamps and reconcile first-seen, last-seen, and publication dates.
- Check C2PA credentials, error-level analysis, lighting, text, and physics for synthetic
  media; a manifest is not proof either way.
- Treat EXIF as a lead, not proof; platforms strip or alter it.
- State confidence:

| Level | Meaning |
|---|---|
| High | Two independent primary sources; low error chance |
| Moderate | One strong primary source plus context |
| Low | Single source or indirect inference |
| Unconfirmed | Lead only; do not report as fact |

## Privacy

- Redact names, emails, phone numbers, addresses, and account IDs unless essential and
  lawfully justified; use role labels or counts.
- Hash personal identifiers with a salted hash; store the salt separately.
- Keep case data in an access-controlled, encrypted workspace; log access and exports.
- Set retention at the start: working notes 90 days, evidence 12 months or until closure.
- Use local models for PII, credentials, or unpublished case data.
- Keep one workspace, identity, and browser profile per case.

## Monitor

| Signal | Source | Action |
|---|---|---|
| New certificate for your brand or a look-alike | Cert Spotter, crt.sh | Validate ownership; request takedown if abusive |
| New subdomain in your zones | Passive DNS, DNS logs | Reconcile with the asset register |
| Credential exposure for your domain | HIBP domain alerts | Force reset, enable MFA, notify staff privately |
| Typosquat or homoglyph registration | Registrar/zone monitoring | Assess impersonation; block and pursue takedown |
| Phishing site or kit | URLScan, PhishTank, brand monitoring | Block at proxy and mail gateway; notify customers |
| Vendor data-sharing change | Contract and disclosure monitoring | Escalate to procurement and legal |
| Unexpected exposed service | Your Shodan/Censys baseline | Confirm whether the change was authorized |

Keep a baseline of expected domains, certificates, and services. Route alerts to a named
owner with a runbook.

## Verify

- Use `example.test`, `example.org`, and RFC 5737 ranges for examples.
- Record the question, in-scope assets, legal basis, and retention before collecting.
- Register a test subdomain or certificate for a controlled name and confirm the
  monitoring alert fires; record time-to-alert and owner.
- Run a sample report through review to confirm redaction and scheduled deletion.

## Report

| Asset | Source | First seen (UTC) | Evidence hash | Owner | Risk | Status |
|---|---|---|---|---|---|---|
| `vpn.example.org` | crt.sh | 2026-03-02T14:05Z | `<hash>` | Network | High — unmanaged access | Open |
| `staging.example.org` | Passive DNS | 2026-03-02T14:20Z | `<hash>` | Platform | Moderate — auth required | In progress |
| `examp1e.org` | Registrar + CT | 2026-03-03T09:10Z | `<hash>` | Brand/legal | High — phishing risk | Takedown filed |

Record observation, inference, confidence, retention date, and destruction method for
each row. Summarize counts by risk and status; keep personal data out of the summary.

## Remediate

- [ ] Reconcile unknown hosts and certificates with the asset register; assign owners.
- [ ] Notify credential exposures privately; enforce reset and MFA.
- [ ] Assess typosquats and impersonation; pursue takedown where warranted.
- [ ] Escalate vendor exposure through procurement and legal.
- [ ] Configure, own, and test monitoring alerts.
- [ ] Delete working copies on schedule and log the deletion.
- [ ] Review the report for accuracy and privacy before distribution.

## References

- Bellingcat Online Investigations Toolkit; OSINT Framework; HIBP Pwned Passwords API;
  RFC 6962 Certificate Transparency; C2PA Content Credentials.
