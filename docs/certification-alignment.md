# Certification Alignment

This matrix makes the relationship between portfolio evidence and certification knowledge explicit. It is a study and portfolio aid, not a claim of official endorsement.

## SC-200 alignment

| Current skill area | Evidence in this project |
|---|---|
| Manage a security operations environment | Structured case workflow, evidence scope, escalation ownership, and reporting |
| Configure protections and detections | Threshold-based KQL detection, baseline considerations, false-positive tuning, and Conditional Access recommendations |
| Manage incident response | Alert validation, severity and disposition, containment, investigation expansion, recovery, closure criteria, and lessons learned |
| Manage security threats | Threat hunting across identities, MITRE ATT&CK mapping, identity telemetry correlation, and post-authentication analysis |

## ISC2 CC alignment

| CC domain | Applied knowledge in this project |
|---|---|
| Security Principles | CIA impact analysis, authentication and MFA, risk assessment, control selection, policy-led escalation, and ethical handling of synthetic data |
| BC, DR and Incident Response Concepts | Incident lifecycle, roles, communications, containment, recovery, and closure criteria |
| Access Controls Concepts | Least privilege, account blocking, verified identity recovery, MFA, session revocation, and Conditional Access |
| Network Security | IP evidence, limitations of geolocation, source blocking trade-offs, and correlation across network indicators |
| Security Operations | Logging, monitoring, SIEM detection, triage, alert tuning, evidence documentation, and escalation |

## Evidence-to-knowledge examples

| Portfolio evidence | Professional capability demonstrated |
|---|---|
| Failure-to-success KQL correlation | Converts telemetry into a defensible alert condition |
| Benign explanations section | Tests assumptions and reduces false-positive risk |
| Risk-based severity rationale | Connects technical evidence to business impact |
| Containment and recovery plan | Applies incident response and access-control principles |
| Synthetic data and limitations | Demonstrates ethical conduct and evidence discipline |
| Phishing triage with header and click evidence (Case 02) | Separates delivery, exposure and compromise, and scopes response to what the evidence supports |
| Process tree and persistence analysis (Case 03) | Recognises attacker tradecraft on endpoints and contrasts it with a routine management baseline |
| Impossible travel tuning (Case 04) | Closes a benign alert correctly and improves the detection with named locations and device context |

## Case coverage by certification topic

| Case | SC-200 topics | ISC2 CC domains |
|---|---|---|
| 01 Password guessing | Detections, incident response, threat hunting | Access Controls Concepts, Security Operations |
| 02 Phishing | Incident response, threat hunting across email data | Security Principles, Incident Response Concepts |
| 03 Suspicious PowerShell | Endpoint detections, incident response, threat hunting | Security Operations, Incident Response Concepts |
| 04 Impossible travel | Detection tuning, identity investigation | Access Controls Concepts, Security Operations |

## Maintenance note

Certification outlines change. Review the official Microsoft SC-200 study guide and ISC2 CC exam outline before adding each new case, then update this matrix when objectives change.

