# SOC Investigation Casebook

A portfolio of four security investigations that show how I triage an alert, analyse evidence, reach a defensible verdict, map behaviour to MITRE ATT&CK and recommend proportionate action. Each case includes a written investigation, a detection query in KQL, the evidence it was built on and a formal incident report.

> **All data in this repository is simulated lab data.** Every organisation, person, device, email domain, address and log record is invented for practice. Nothing here is a real incident, and nothing here is taken from a current or former employer. IP addresses come from the documentation ranges reserved for examples, and domains use the reserved `.example` top level.

## Contents

* [Author](#author)
* [Casebook index](#casebook-index)
* [What each case contains](#what-each-case-contains)
* [How to use this repository](#how-to-use-this-repository)
* [Investigation method](#investigation-method)
* [Skills demonstrated](#skills-demonstrated)
* [Repository layout](#repository-layout)
* [Responsible use statement](#responsible-use-statement)
* [Disclaimer](#disclaimer)

## Author

**Mosa Mofokeng**  
Emerging cybersecurity professional focused on SOC operations, threat detection, incident response, Microsoft Sentinel and governance, risk and compliance.

* GitHub: [Sasa021](https://github.com/Sasa021)
* LinkedIn: [linkedin.com/in/mosa-m-159919264](https://www.linkedin.com/in/mosa-m-159919264)

## Casebook index

| Case | Scenario | Verdict | Severity | Detection | Primary ATT&CK techniques |
|---|---|---|---|---|---|
| [01](case-01-brute-force/investigation.md) | Password guessing followed by a successful sign in | True positive | High | [KQL](case-01-brute-force/detection-query.kql) | T1110.001, T1078.004 |
| [02](case-02-phishing/investigation.md) | Payroll themed phishing email from a lookalike domain | True positive | Medium | [KQL](case-02-phishing/detection-query.kql) | T1566.002, T1204.001, T1656, T1583.001 |
| [03](case-03-suspicious-powershell/investigation.md) | Hidden, encoded PowerShell started by an Office document | True positive | High | [KQL](case-03-suspicious-powershell/detection-query.kql) | T1059.001, T1027.010, T1053.005, T1071.001 |
| [04](case-04-impossible-travel/investigation.md) | Impossible travel alert caused by a corporate VPN | Benign positive | Informational | [KQL](case-04-impossible-travel/detection-query.kql) | T1078.004 (tested and rejected) |

Reports: [IR-2026-001](case-01-brute-force/incident-report.md), [IR-2026-002](case-02-phishing/incident-report.md), [IR-2026-003](case-03-suspicious-powershell/incident-report.md), [IR-2026-004](case-04-impossible-travel/incident-report.md).

The set covers two identity cases, one email case and one endpoint case, and it includes a benign outcome on purpose. Good analysts also close alerts correctly and tune the detection that raised them.

### Case summaries

**Case 01, password guessing.** Eight failed sign ins from one address were followed by a success from the same address. The case weighs user error, a stale app and VPN routing, and concludes the account is compromised until proven otherwise.

**Case 02, phishing.** A message from `contoso-payroll.example` failed SPF and DMARC and reached four staff. One user clicked. The case uses headers, delivery records and click records, and ends with purge, block and precautionary reset actions.

**Case 03, suspicious PowerShell.** Word started a hidden, encoded PowerShell process that contacted an external address and created a scheduled task. The case contrasts the activity with a routine Intune script to show a baseline.

**Case 04, impossible travel.** Two sign ins 11 minutes apart appeared roughly 9,685 km apart. Device continuity and a VPN egress reference show the alert is benign, and the outcome is a tuned detection.

## What each case contains

| File | Purpose |
|---|---|
| `investigation.md` | The analyst narrative: verdict, timeline, alternatives considered, ATT&CK mapping, response and risk rationale |
| `incident-report.md` | A short formal report with classification, actions, communication and closure criteria |
| `detection-query.kql` | The detection logic used to find the activity, written in KQL for Microsoft Sentinel |
| `evidence.csv` | Simulated lab records the investigation is built on. Some cases add further evidence files |

Supporting material lives in [`docs/`](docs/) and the blank case format is in [`templates/investigation-template.md`](templates/investigation-template.md).

## How to use this repository

**To read it.** Start with the index above, open a case investigation and read it from the executive assessment down. Then open the detection query and the evidence file to see how the verdict is supported.

**To run a detection.** Each `detection-query.kql` file is written for Microsoft Sentinel or Defender XDR advanced hunting. In a lab workspace with the matching table, paste a query and run it. Files with more than one query label each one, and each should be run on its own. The records in `evidence.csv` use the same column names as the log tables, so they can be uploaded to a lab workspace as a custom table or loaded into a notebook to rehearse the logic.

**To check the repository.** Run the consistency checker, which needs only Python 3.8 or later and no extra packages:

```
python3 scripts/check_repo.py
```

It checks that every relative link resolves, that each case has its four core files, that evidence files parse, that every IP address is in a documentation range, that each investigation has the template headings, that the KQL brackets balance, and that the evidence supports the headline claim of each case. It exits with a non zero status if anything fails.

**To add a case.** Copy [`templates/investigation-template.md`](templates/investigation-template.md) into a new folder named `case-NN-short-name`, add the four core files, label all data as simulated lab data, then add the case to the index, to [`docs/mitre-attack-coverage.md`](docs/mitre-attack-coverage.md) and to [`docs/certification-alignment.md`](docs/certification-alignment.md). Run the checker before committing.

## Investigation method

1. Validate the alert and the evidence source.
2. Establish a timeline and a baseline.
3. Correlate identity, source, location, device and result data.
4. Consider benign and malicious explanations.
5. Determine disposition and severity.
6. Map observed behaviour to MITRE ATT&CK.
7. Recommend containment, eradication, recovery and improvements.

## Skills demonstrated

* KQL detection writing for Microsoft Sentinel and Defender XDR tables
* Microsoft Entra sign in analysis, including geolocation limits and VPN context
* Email authentication analysis with SPF, DKIM and DMARC, and phishing triage
* Endpoint process tree analysis and persistence detection
* Alert triage, incident classification and detection tuning
* Timeline reconstruction and evidence based reasoning
* MITRE ATT&CK mapping that stays within what the evidence shows
* Risk based containment and recovery recommendations
* Clear technical and management reporting

## Repository layout

```
case-01-brute-force/            Investigation, report, KQL and evidence
case-02-phishing/               Investigation, report, KQL, evidence, click records, headers
case-03-suspicious-powershell/  Investigation, report, KQL, process and network evidence
case-04-impossible-travel/      Investigation, report, KQL, evidence, VPN egress reference
docs/                           Certification alignment and ATT&CK coverage
scripts/                        Repository consistency checker
templates/                      Blank investigation template
```

## Responsible use statement

This is a defensive portfolio project. All cases, names and evidence are simulated lab data. The IP ranges are documentation only address space, and the domains are reserved example domains. No credentials, live targets, customer information or confidential employer data are included. The encoded command in case 03 decodes to a harmless marker string.

## Disclaimer

This independent project is aligned to publicly available certification objectives. It is not endorsed by, affiliated with or an official training product of Microsoft, ISC2 or MITRE.

Created and maintained by Mosa Mofokeng.
