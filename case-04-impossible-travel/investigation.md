# Case 04: Impossible Travel Alert Explained by a Corporate VPN

**Simulated lab data.** This case is a practice scenario. The user, company, devices and addresses are invented, the IP addresses come from documentation ranges and the geolocation of each address is assigned for the exercise. It is not a real incident and not an incident from any employer.

## Executive assessment

**Disposition:** Benign positive  
**Severity:** Informational  
**Confidence:** Medium to High  
**Affected identity:** `procurement.analyst@contoso.example`

The alert fired correctly on the data: two successful sign ins 11 minutes apart appeared to come from Cape Town and Amsterdam, roughly 9,685 km apart. Further evidence shows both sign ins used the same enrolled, compliant device, and the Amsterdam address is the corporate VPN egress node, which is not listed as a named location. The activity is legitimate, and the lasting action is to tune the detection, not to contain the account.

## Alert question

Did the account sign in from two places that a person could not travel between, which would suggest stolen credentials or a stolen session, or is there a benign explanation?

## Evidence integrity and scope

* Sources: `evidence.csv` (synthetic Entra style sign in records) and `vpn-egress-reference.csv` (a simulated internal reference for egress addresses).
* Scope: one identity, two source addresses and an 88 minute window on 8 September 2026.
* Limitation: no VPN gateway logs, no device endpoint telemetry and no user interview are available. The VPN explanation rests on the address reference and on device continuity.
* Distances use the great circle formula with the coordinates in the evidence file.
* Documentation addresses `198.51.100.0/24` and `192.0.2.0/24` are deliberately used. They are not live investigation targets.

## Timeline

| Time (UTC) | Event | Analyst interpretation |
|---|---|---|
| 07:52:10 | Sign in to Microsoft 365 from `198.51.100.60` (Cape Town), MFA completed, device `DEV-0042` | Normal start of day from the office egress address |
| 08:03:41 | Sign in to SharePoint Online from `192.0.2.45` (Amsterdam), device `DEV-0042`, no new MFA prompt | The alert trigger. 11 minutes 31 seconds after the first sign in and about 9,685 km away |
| 08:41:15 | Sign in to Teams from `198.51.100.60` (Cape Town), device `DEV-0042` | Second alert pair, Amsterdam to Cape Town 37 minutes 34 seconds apart. Same explanation |
| 09:20:48 | Sign in to OneDrive from `198.51.100.60` (Cape Town), device `DEV-0042` | Continues normal pattern |

## Analysis

### Indicators supporting malicious activity

* The distance between the two locations is about 9,685 km, and the implied speed is far above any commercial flight.
* The Amsterdam sign in did not trigger a new MFA prompt.
* The Amsterdam sign in is the only one from that country in the evidence, so there is no history to show it is normal for this user.

### Alternative explanations considered

**VPN or proxy egress.** Strongly supported. `192.0.2.45` is a corporate VPN egress node in the reference file, so a user connected to the VPN appears to sign in from the node location, not from their physical location.

**Stolen credentials or a stolen session token.** Would normally show a different device or a new client, a new MFA registration, or later suspicious activity. All four sign ins share device `DEV-0042`, the device is compliant, and the client type is the same. An attacker replaying a stolen token from a different machine would be expected to differ on at least one of those.

**Genuine travel.** Ruled out by physical impossibility and by the return to Cape Town 38 minutes later.

**Inaccurate IP geolocation.** Possible for any address. It is not needed here because the VPN explanation is already supported, but it is a reminder not to treat geolocation as proof.

### Determination

The alert is a benign positive. The detection logic worked as designed, but the user is on the corporate VPN and the egress address is missing from the trusted named locations. The user should still confirm the VPN use in a quick check, which is low cost and closes the gap in the evidence.

## MITRE ATT&CK mapping

| Technique | ID | Evidence based use |
|---|---|---|
| Valid Accounts: Cloud Accounts | T1078.004 | Considered and tested as the hypothesis for this alert. Not supported by the evidence |

No adversary technique is mapped because the activity is assessed as legitimate. Mapping a hypothesis that was tested and rejected shows how the conclusion was reached without overstating the alert.

## Response recommendations

### Immediate containment

1. No account block is needed. Do not revoke sessions for a benign positive, which would disrupt the user without reducing risk.
2. Keep the alert open until the user or the VPN owner confirms the VPN session.

### Investigation expansion

1. Ask the user through a normal channel whether they were on the VPN at 08:03 UTC.
2. Review VPN gateway logs for a session from `DEV-0042` at that time, if available.
3. Check whether the same egress address caused earlier alerts that were closed as false positives.

### Recovery and improvement

* Add `192.0.2.45` to the trusted named locations with an owner and a review date.
* Use the tuned query in `detection-query.kql`, which excludes known egress addresses and requires a device change.
* Keep a baseline version of the detection so a stolen session on a trusted address is still reviewed using other signals.
* Record the alert volume before and after tuning so the improvement can be measured.

## Risk rationale

Likelihood of compromise is low because device, compliance state and client are consistent across all sign ins. Confidentiality and integrity impact would be moderate if the activity were hostile, because the account uses SharePoint and OneDrive, but there is no evidence of hostile activity. Severity is Informational. The main business value is a cleaner detection that analysts can trust.

## Analyst conclusion

Close as a benign positive after the VPN confirmation, and tune the detection and named locations so the same VPN egress does not raise the alert again. Confidence is Medium to High because the explanation rests on the address reference and device continuity, not on VPN gateway logs.
