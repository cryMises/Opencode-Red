---
name: offensive-osint
description: "Defensive open-source intelligence (OSINT) practice for lawful, consent-based research and external exposure management. Covers authorization and legal basis, scope definition, privacy law (GDPR/CCPA equivalents), data minimization and purpose limitation, ethical boundaries and harm reduction, a defensible collection-and-provenance workflow, external attack-surface inventory for assets you own, brand and typosquat monitoring, credential-exposure monitoring through k-anonymity services without handling plaintext secrets, third-party and vendor risk, sanctions and PEP screening, fraud and crypto tracing for authorized investigators, verification and analytic confidence, privacy-preserving data handling, defender detection and monitoring, safe verification on test domains, and an exposure-register reporting template. Use when planning authorized external exposure assessments, verifying public-source findings, monitoring your own brand or supply chain, or building a defensible research record."
---

# OSINT for Defensive Security and Authorized Research — Defensive Practice

Open-source intelligence is the disciplined use of public information to answer a specific question. In a defensive context that question is almost always about your own organization, your supply chain, or a matter with a clear legal or public-interest basis — not about profiling private people. The same public sources that support investigations can also enable harassment and fraud, so the difference between legitimate research and harm is authorization, scope, purpose, and restraint.

This skill describes how to collect, verify, retain, and report public-source information so the result is accurate, lawful, and defensible. It does not describe how to obtain unauthorized access, acquire stolen data, or build profiles of private individuals.

## Authorization and Scope

Every collection activity needs a basis before the first query is run.

- **Written authorization or a legitimate legal basis.** For work on an organization, obtain a signed authorization, statement of work, or engagement letter that names the assets, people, and time window. For research or journalistic work, document the public-interest or legal basis, the supervising editor or counsel, and the intended publication. "It is public" is not, by itself, an authorization.
- **Defined scope.** Write down the exact domains, subsidiaries, brands, IP ranges, vendors, and jurisdictions in scope. Record exclusions explicitly. Scope covers people as well as systems: state whether individuals may be identified and under what justification.
- **Applicable privacy law.** Identify the regimes that apply to the data and the subjects — for example the GDPR and national implementations, the UK GDPR, CCPA/CPRA, and sector rules. Confirm lawful basis, data-subject rights, cross-border transfer limits, and breach-notification duties with counsel where required.
- **Terms of service.** Respect the terms of the sources you use. Automated scraping, rate limits, and account requirements are contractual and sometimes legal constraints. Do not circumvent access controls to obtain data.
- **Data minimization and purpose limitation.** Collect only what the question requires, and use it only for the stated purpose. Do not stockpile personal data "in case it is useful." Do not repurpose an exposure assessment into people-profiling.
- **No collection about private individuals without a lawful basis.** Public figures acting in a public capacity may be in scope for a defined compliance or journalistic purpose. Private individuals are not targets by default. When an individual appears incidentally (a certificate contact, a registrar email), record only what is necessary and redact the rest.
- **Stop and escalate.** If you encounter out-of-scope systems, another party's data, evidence of an active intrusion, or material that implies illegality, stop, preserve what you have, and notify the engagement lead and counsel. Do not keep exploring.

Record every scope change and its approval in the case log. The final report must match that log.

## Why This Matters

An organization's public footprint is larger than its asset inventory. Certificates reveal internal hostnames, subdomains reveal forgotten services, code repositories leak keys, and look-alike domains appear within hours of a brand launch. Defenders who understand what is publicly observable can shrink that exposure before an adversary uses it.

The threat is dual-use. The methods here are the same ones used for harassment, doxxing, and fraud. A professional practice therefore separates the *capability* from the *permission*: the technique is neutral, the authorization and purpose are not. Documenting both is what makes the work defensible to a regulator, a court, or an auditor.

## Ethical and Legal Boundaries

The following are out of scope for this skill and for professional defensive work. They are not "advanced techniques"; they are prohibited.

| Prohibited | Why |
|---|---|
| Doxxing, harassment, stalking, intimidation | Targets private individuals and causes direct harm. |
| Purchased or leaked breach dumps; credential search vendors | Handling stolen data is unlawful in most jurisdictions and creates new victims. |
| Credential harvesting, phishing, pretexting, social engineering without written authorization | Deception to obtain access or secrets. |
| Unauthorized access, scanning third parties, circumventing access controls | Illegal in most jurisdictions regardless of intent. |
| Face recognition or reverse image search of private individuals | Disproportionate, often unlawful, and a common vector for abuse. |
| Building profiles of employees, family, or contacts | Not necessary for exposure management and frequently harmful. |
| Publishing identifying details of non-public people | Irreversible harm; rarely justified by the investigation. |

**Public does not mean fair game.** Information can be lawful to view and still unfair or harmful to aggregate, publish, or retain. Ask three questions before collecting or sharing: Is there a lawful basis? Is the collection proportionate to the question? Would publication cause harm that outweighs the public interest? If any answer is unclear, pause and escalate.

**Harm reduction.** Prefer aggregate findings over individual identification. Report "17 employees have credentials in a breach" rather than naming them. Redact contact details in reports. Notify affected people privately through your organization's process instead of publishing. When in doubt, collect less.

## A Defensible Workflow

Use the same sequence for every engagement. It produces a record that survives review.

1. **Define the intelligence question.** Write one sentence: "Which internet-facing services belong to `example.org` and are not in the asset register?" A vague question produces unbounded collection.
2. **Define scope and legal basis.** Record authorization, in-scope assets and people, exclusions, applicable law, and retention. Get sign-off before collecting.
3. **Collect only public sources.** Use the vetted sources below. Do not log in with another person's account, circumvent paywalls or access controls, or use stolen data.
4. **Corroborate with a second source.** A single source is a lead, not a finding. Confirm registration data against a registry, a hostname against certificate transparency and passive DNS, a person's role against a primary corporate record.
5. **Record provenance.** For every artifact capture the canonical URL, the UTC timestamp of retrieval, and a SHA-256 hash of the saved copy. Note the tool and version.
6. **Analyze.** Separate observation from inference. Assign a confidence level. State what the evidence does and does not show.
7. **Retain the minimum.** Keep the evidence needed for the report and any legal hold. Redact or hash personal data that is not essential.
8. **Delete on schedule.** Destroy working copies at the end of the retention period, record the deletion, and keep only the finalized report and evidence manifest.

A minimal provenance record, stored as JSON Lines, one object per artifact:

```json
{"case_id":"EXT-2026-014","url":"https://crt.sh/?q=example.org","retrieved_utc":"2026-03-02T14:05:11Z","sha256":"<hash-of-saved-response>","tool":"crt.sh web UI","observation":"42 certificates","confidence":"high","source_type":"certificate-transparency"}
```

Keep the raw capture alongside the record, read-only, in the case workspace. Never edit an original artifact; annotate copies.

## Defensive Use Cases

| Use case | Question it answers | Primary sources |
|---|---|---|
| External exposure inventory | What do we expose that we do not know about? | Certificate transparency, passive DNS, your own scan data, ASN records |
| Brand and typosquat monitoring | Is someone impersonating us or our customers? | Domain registrations, certificate issuance, phishing feeds |
| Credential-exposure monitoring | Are our people or domains in known breaches? | Have I Been Pwned notifications and k-anonymity range API only |
| Third-party and vendor risk | What does a critical supplier expose? | Corporate registries, certificate transparency, public advisories |
| Sanctions and PEP screening | Is a counterparty or beneficial owner listed? | OFAC, EU and UN lists, OpenSanctions |
| Fraud and crypto tracing | Where did funds move, for an authorized investigation? | Public block explorers, labeled analytics, court-authorized data |
| Incident attribution | What infrastructure is associated with an intrusion? | Threat-intel platforms, passive DNS, CT history, with provenance |

**Credential exposure, done safely.** Use Have I Been Pwned's domain and account notification features and its Pwned Passwords range API, which returns only a count for a hash prefix (k-anonymity). Never retrieve, store, or test plaintext passwords, and never use purchased breach data. Report exposure to the affected team so they can force a reset; do not attempt to log in with recovered credentials.

**Own assets only for scanning.** Shodan, Censys, and similar measurement services may be used to review *your own* registered ranges, or a client's under written authorization. Querying a third party's infrastructure to enumerate services is out of scope unless that party has authorized it.

## Source Categories and Vetted Public Tools

The lists below are starting points. Prefer primary sources, record what you used, and check each source's terms before automating access.

### Search Engines and General Directories

| Resource | Use |
|---|---|
| [OSINT Framework](https://osintframework.com/) | Catalogue of public sources by category |
| [Bellingcat Online Investigations Toolkit](https://www.bellingcat.com/resources/2024/09/24/bellingcat-online-investigations-toolkit/) | Verified tools and methods for journalists |
| [Brave Search](https://search.brave.com/) | Independent index, non-personalized results |
| [Kagi](https://kagi.com/) | Privacy-respecting search |
| [Google Fact Check Explorer](https://toolbox.google.com/factcheck/explorer) | Cross-site fact-check search |
| [Carrot2](https://search.carrot2.org/) | Clusters results by topic |

### Corporate Registries and Public Records

| Resource | Use |
|---|---|
| [OpenCorporates](https://opencorporates.com/) | Company registration across jurisdictions |
| [SEC EDGAR](https://www.sec.gov/edgar.shtml) | US public-company filings and disclosures |
| [EU TED](https://ted.europa.eu/) | EU public procurement notices |
| [OpenOwnership Register](https://register.openownership.org/) | Beneficial-ownership datasets |
| [OCCRP Aleph](https://aleph.occrp.org/) | Investigative document and company-record archive |
| [MuckRock](https://www.muckrock.com/) | FOIA requests and released documents |

Use registries to confirm legal entity, jurisdiction, directors, and ownership. Prefer the official registry over an aggregator when the two disagree, and note the retrieval date — registries change.

### Sanctions, PEP, and Compliance

| Resource | Use |
|---|---|
| [OFAC Sanctions Search](https://sanctionssearch.ofac.treas.gov/) | US SDN and consolidated lists |
| [EU Sanctions Map](https://www.sanctionsmap.eu/) | EU restrictive measures |
| [OpenSanctions](https://www.opensanctions.org/) | Aggregated sanctions, PEP, and watchlists |
| [UN Security Council Consolidated List](https://www.un.org/securitycouncil/content/un-sc-consolidated-list) | UN designations |

Screening is a matching exercise, not a determination. A name match requires corroboration on additional identifiers before any action; false positives are common and have consequences. Record the list version and date checked.

### Certificate Transparency

| Resource | Use |
|---|---|
| [crt.sh](https://crt.sh/) | Search CT logs for hostnames and issuers |
| [Cert Spotter](https://sslmate.com/certspotter) | CT monitoring and alerts for your domains |
| [Censys Certificates](https://search.censys.io/certificates) | Certificate attribute pivots, own assets |
| [CertStream](https://certstream.calidog.io/) | Real-time CT feed for monitoring pipelines |

CT is the highest-value passive source for finding forgotten subdomains. Treat every hostname as a lead until confirmed against DNS or an authorized scan.

### Passive DNS and Internet Measurement

| Resource | Use |
|---|---|
| [SecurityTrails](https://securitytrails.com/) | Passive DNS history and asset discovery |
| [RIPEstat](https://stat.ripe.net/) | IP/ASN history, routing, abuse contacts |
| [PeeringDB](https://www.peeringdb.com/) | Facility and peering records |
| [Hurricane Electric BGP Toolkit](https://bgp.he.net/) | ASN, prefix, and peer data |
| [Shodan](https://www.shodan.io/) | Service exposure for your own ranges |
| [Censys](https://search.censys.io/) | Host and service data for authorized assets |
| [GreyNoise](https://viz.greynoise.io/) | Separate background scanning from targeted activity |

Passive DNS shows historical resolution and can reveal infrastructure that no longer serves your site. Keep a baseline so you can alert on change.

### Threat Intelligence

| Resource | Use |
|---|---|
| [MISP Project](https://www.misp-project.org/) | Sharing and correlating indicators |
| [OpenCTI](https://www.opencti.io/) | Threat-intelligence knowledge graph |
| [abuse.ch](https://abuse.ch/) | URLhaus, ThreatFox, MalwareBazaar, SSLBL feeds |
| [PhishTank](https://www.phishtank.com/) / [OpenPhish](https://openphish.com/) | Phishing URL feeds |
| [Malpedia](https://malpedia.caad.fkie.fraunhofer.de/) | Malware family references |

Treat indicators as time-bound. A domain associated with a campaign last year may be parked or reassigned today; always re-check before acting.

### Archiving and Evidence

| Resource | Use |
|---|---|
| [archive.today](https://archive.today/) | Timestamped snapshot of a public page |
| [URLScan.io](https://urlscan.io/) | Passive page scan with resource map |
| [ArchiveBox](https://archivebox.io/) | Self-hosted archival of HTML, PDF, screenshots |
| [Browsertrix Crawler](https://github.com/webrecorder/browsertrix-crawler) | Archival crawling with WARC export |
| [SingleFileZ](https://github.com/gildas-lormeau/SingleFileZ) | Self-contained offline page archive |
| Wayback Machine Save Page Now | On-demand archiving with a stable URL |

Archive before you analyze. Pages change, get deleted, or become geo-blocked; the capture with a timestamp and hash is the evidence.

### Metadata and Media Verification

| Resource | Use |
|---|---|
| [ExifTool](https://exiftool.org/) | Read and preserve image/document metadata |
| [Forensically](https://29a.ch/photo-forensics/) | Error-level analysis, clone detection, metadata view |
| [Jimpl](https://jimpl.com/) | Browser EXIF viewer |
| [C2PA Verify](https://verify.contentauthenticity.org/) | Verify content credentials and provenance |
| [InVID & WeVerify](https://www.invid-project.eu/tools-and-services/invid-verification-plugin/) | Video verification workflow |
| [MediaInfo](https://mediaarea.net/en/MediaInfo) | Technical container and stream data |

Metadata is easily stripped, altered, or fabricated. Treat it as a lead, corroborate with an independent source, and record which parser produced each value.

### Geospatial Verification

| Resource | Use |
|---|---|
| [Sentinel Hub EO Browser](https://apps.sentinel-hub.com/eo-browser/) | Sentinel and Landsat imagery |
| [NASA Worldview](https://worldview.earthdata.nasa.gov/) | Daily global satellite imagery |
| [SunCalc](https://www.suncalc.org/) | Sun position for chronolocation |
| [Overpass Turbo](https://overpass-turbo.eu/) | Structured OpenStreetMap queries |
| [Mapillary](https://www.mapillary.com/app) | Crowdsourced street-level imagery |
| [Open Infrastructure Map](https://openinframap.org/) | Visible infrastructure networks |

Geolocation should rest on multiple independent features — terrain, signage, road markings, shadow direction — not a single match. For journalism, follow the outlet's verification standard and editorial review.

### Privacy-Preserving AI Analysis

Use local models for any material that contains personal data, credentials, or case-sensitive indicators. Cloud assistants log inputs and may train on them.

| Option | Notes |
|---|---|
| [Ollama](https://ollama.com/) | Run local models; data stays on the host |
| [LM Studio](https://lmstudio.ai/) | Local model desktop client |
| [GPT4All](https://gpt4all.io/) | Offline local assistant |

For non-sensitive, already-public material, cloud models can summarize or extract entities, but the same rule applies: no PII, no unique pivots, no unpublished case data. When in doubt, use a local model or do the work manually.

## Verification and Analytic Rigor

Accuracy is the product. A confident wrong answer is worse than an admitted gap.

- **Corroborate.** Require a second independent source for any material claim. Independence matters: two sites quoting the same press release are one source.
- **Establish chronology.** Record UTC timestamps and time zones. Reconcile first-seen, last-seen, and publication dates. Screenshots without a timestamp are weak evidence.
- **Check for synthetic media.** Look for C2PA content credentials, run error-level analysis, compare against known authentic imagery, and check for inconsistent lighting, text, or physics. Absence of a manifest is not proof of manipulation, and presence is not proof of authenticity.
- **Treat metadata with caution.** EXIF can be removed by any platform or edited by anyone. Use it to generate leads, then confirm.
- **Separate observation from inference.** "A certificate for `vpn.example.org` was issued on 3 March" is an observation. "This is an unmanaged VPN" is an inference until confirmed in the asset register.
- **Assign confidence.** State it explicitly and consistently.

| Level | Meaning |
|---|---|
| High | Confirmed by two independent primary sources; low chance of error |
| Moderate | One strong primary source plus corroborating context |
| Low | Single source or inference from indirect evidence; needs verification |
| Unconfirmed | Lead only; do not report as fact |

Record the source, retrieval time, and confidence for each finding so a reviewer can re-derive your conclusion.

## Privacy and Data Handling

- **Redact.** Remove names, emails, phone numbers, addresses, and account identifiers from reports unless essential to the finding and lawfully justified. Replace with role labels ("registrant contact") or counts.
- **Hash personal data.** Where you must retain a personal identifier for matching, store a salted hash and retain the salt separately with access control. This supports comparison without exposing the value.
- **Need-to-know storage.** Keep case data in an access-controlled workspace. Grant access by role, log who viewed or exported evidence, and encrypt at rest and in transit.
- **Retention schedule.** Define retention at the start. A common pattern: working notes 90 days, evidence 12 months or until the matter closes, final report per organizational policy or legal hold. Delete on schedule and record the destruction.
- **No cloud LLM upload of PII.** Use local models for anything sensitive. Do not paste breach data, personal records, or unpublished indicators into hosted assistants.
- **Separate case workspaces.** One workspace, credentials, and browser profile per case. Never mix client data, and never reuse an investigative identity across unrelated matters.

| Data class | Handling |
|---|---|
| Public, non-personal | Retain with provenance; may be shared internally |
| Personal but necessary | Minimize, redact in reports, hash where matching is needed |
| Sensitive personal | Lawful basis required; restrict access; short retention |
| Credentials or secrets found | Do not use; notify owner; store only a reference, never plaintext |

## Detection and Monitoring for Defenders

Turn the collection workflow into recurring monitoring so exposure is caught early.

| Signal | Source | Response |
|---|---|---|
| New certificate for your brand or a look-alike | Cert Spotter, crt.sh, CT pipeline | Validate the hostname, check ownership, request takedown if abusive |
| New subdomain resolving in your zones | Passive DNS, DNS logs | Reconcile with the asset register; retire or secure unknown hosts |
| Credential exposure for your domain | Have I Been Pwned domain alerts | Force resets, enable MFA, notify affected staff privately |
| Typosquat or homoglyph registration | Registrar/zone monitoring, certificate issuance | Assess impersonation risk, block, and pursue takedown |
| Look-alike site or phishing kit | URLScan, PhishTank, brand monitoring | Block at proxy and mail gateway, report, notify customers |
| Unauthorized data sharing by a vendor | Contract review, public disclosure monitoring | Escalate to procurement and legal, reassess the vendor |
| Sudden change in exposed service | Your own Shodan/Censys baseline | Confirm whether the change was authorized |

Keep a baseline of expected domains, certificates, and services so alerts are meaningful. Route notifications to a named owner with a runbook; an unowned alert is noise.

## Safe Verification

Prove the workflow and the monitoring rules on assets you control before applying them to a client.

- **Restrict to your own domain or a written-authorization target.** Use an organization-owned test domain or a client engagement with a signed scope.
- **Use reserved test names.** `example.test`, `example.org`, and RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) are safe for examples.
- **Document scope before collection.** Write the question, the in-scope assets, the legal basis, and the retention period, then get approval. Do not begin with the first query.
- **Confirm a detection fires.** Register a test subdomain or issue a certificate for a controlled test name and verify your monitoring alerts as expected. Record the time to alert and the owner notified.
- **Validate redaction and retention.** Run a sample report through review to confirm personal data is redacted and the retention job deletes working copies on schedule.

```text
# Scope record (fill before collecting)
Case:            EXT-2026-014
Question:        Which public hostnames belong to example.org but are absent from the asset register?
Authorization:   Signed SOW dated 2026-02-20; owner: Security Engineering
In scope:        example.org and its subdomains; ASN 64500 (owned ranges)
Excluded:        customer tenants; third-party SaaS not owned by the organization
Legal basis:     Legitimate interest in protecting organizational assets; GDPR Art. 6(1)(f)
Retention:       Working notes 90 days; evidence 12 months; report per policy
Approved by:     <name>, <role>, <date>
```

## Reporting Template — Exposure Register

Report exposure as a register the asset owner can act on. One row per finding, with provenance and a named owner. Keep the confidence and evidence columns so reviewers can re-check.

| Asset | Source | First seen (UTC) | Evidence hash (SHA-256) | Owner | Risk | Remediation status |
|---|---|---|---|---|---|---|
| `vpn.example.org` | Certificate transparency (crt.sh) | 2026-03-02T14:05Z | `<hash>` | Network team | High — unmanaged remote access | Open |
| `staging.example.org` | Passive DNS | 2026-03-02T14:20Z | `<hash>` | Platform team | Moderate — auth required | In progress |
| Look-alike `examp1e.org` | Registrar + CT | 2026-03-03T09:10Z | `<hash>` | Brand / legal | High — phishing risk | Takedown filed |
| Vendor `supplier.example` | Public advisory | 2026-03-04T11:00Z | `<hash>` | Procurement | Moderate — patch pending | Monitoring |

For each row, record the observation, the inference, and the confidence level in the accompanying notes. State the retention date and the destruction method for the underlying evidence. Summarize counts by risk and status for leadership, but keep personal data out of the summary.

## Remediation Checklist

- [ ] Authorization, scope, legal basis, and retention recorded before collection.
- [ ] Every finding corroborated by a second independent source.
- [ ] Provenance captured: URL, UTC timestamp, SHA-256, tool and version.
- [ ] Observation separated from inference; confidence assigned.
- [ ] Personal data minimized, redacted, or hashed; no plaintext secrets stored.
- [ ] Unknown hosts and certificates reconciled with the asset register; owners assigned.
- [ ] Credential exposures notified privately and resets enforced with MFA.
- [ ] Typosquats and impersonation assessed and takedown pursued where warranted.
- [ ] Vendor exposure escalated through procurement and legal.
- [ ] Monitoring alerts configured, owned, and tested.
- [ ] Working copies deleted on schedule; deletion logged.
- [ ] Report reviewed for accuracy and privacy before distribution.

## References

- Bellingcat, *Online Investigations Toolkit* — https://www.bellingcat.com/resources/2024/09/24/bellingcat-online-investigations-toolkit/
- OSINT Framework — https://osintframework.com/
- GDPR (Regulation (EU) 2016/679) — https://eur-lex.europa.eu/eli/reg/2016/679/oj
- California Consumer Privacy Act / CPRA — https://oag.ca.gov/privacy/ccpa
- OWASP, *Attack Surface Analysis Cheat Sheet* — https://cheatsheetseries.owasp.org/cheatsheets/Attack_Surface_Analysis_Cheat_Sheet.html
- OWASP, *OSINT* guidance in the testing guide — https://owasp.org/www-project-web-security-testing-guide/
- CISA, *External Attack Surface Management* guidance — https://www.cisa.gov/
- UK ICO, *Data protection and journalism code* — https://ico.org.uk/
- Have I Been Pwned, *Pwned Passwords k-anonymity* — https://haveibeenpwned.com/API/v3#PwnedPasswords
- Certificate Transparency (RFC 6962) — https://datatracker.ietf.org/doc/html/rfc6962
- C2PA, *Content Credentials* — https://c2pa.org/
