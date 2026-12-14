# Incident Report IR-2026-004

**Simulated lab data.** This report documents a practice scenario with an invented user and addresses. It is not a real incident.

## Summary

On 8 September 2026, an impossible travel alert fired for `procurement.analyst@contoso.example` because successful sign ins appeared from Cape Town and Amsterdam 11 minutes apart. Evidence shows the same compliant device was used for every sign in, and the Amsterdam address is the corporate VPN egress node. The event is classified as an informational benign positive and the response is detection tuning.

## Classification

| Field | Value |
|---|---|
| Category | Identity alert / benign activity |
| Severity | Informational |
| Status | Open pending VPN confirmation and tuning |
| Confidence | Medium to High |
| Data affected | None identified |
| Business impact | None. Analyst time lost to a noisy alert |

## Detection and analysis

The detection compares consecutive successful sign ins by one user, calculates distance and implied speed, and alerts above 900 km per hour. The alert was technically correct. Device continuity, compliance state and the VPN egress reference explain it. The control gap is that the VPN egress address was not in the trusted named locations.

## Actions required

| Priority | Owner | Action | Completion evidence |
|---|---|---|---|
| P3 | SOC | Confirm the VPN session with the user or the VPN owner | Ticket note |
| P3 | Identity team | Add the VPN egress address to named locations | Named location record |
| P3 | Security engineering | Deploy the tuned detection and compare alert volume | Before and after alert counts |

## Communication

No escalation is required. Inform the identity team and the VPN owner of the tuning change, and note the closure in the ticket.

## Closure criteria

* The VPN session is confirmed.
* The egress address is listed with an owner and a review date.
* The tuned detection is in place.
* The alert volume change is recorded as a lesson learned.
