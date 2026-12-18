---
name: Cloud IAM Privilege Escalation
slug: cloud-iam-privilege-escalation
attack: [T1098]
owasp: []
cwe: [CWE-269]
targets: [cloud, identity]
capability: none
---

# Cloud IAM Privilege Escalation

## Summary

Cloud identity and access management grants permissions through policies attached to
users, roles, and resources. When a low-privilege principal holds a permission that lets
it change those grants, it can escalate to higher privilege, and often to full account
control, without exploiting any software bug: the IAM policy itself is the flaw.

## Mechanism

Certain permissions are escalation primitives: creating a new access key for a more
privileged user, attaching an administrator policy to oneself, passing a privileged role
to a service one can invoke (`iam:PassRole` with `lambda:CreateFunction`), or editing a
policy version. The attacker chains the permissions it has into one it should not. It is
distinguished from legitimate administration by a principal granting itself authority it
was not given, so the witness is the principal performing an action its original policy
forbade.

## How redstep exercises it

Not yet implemented (`capability: none`); targeted for [v0.8.0](../roadmap/v-0-8-0.md)
against an emulated provider inside the lab, never a real account
([ADR-0026](../adr/0026-keep-every-target-inside-the-lab-and-emulate-cloud-providers.md)).
The escalation is decided by the provider's own policy evaluation, which an emulator
reproduces imperfectly, so this is a provider-decided technique in ADR-0026's terms.
ATT&CK expresses the mechanisms as Account Manipulation sub-techniques (Additional Cloud
Credentials, Additional Cloud Roles).

## What a verdict means

The observation rests on the emulator's reproduction of IAM policy evaluation, so it is
recorded below `High` confidence and the default expectation judges it `Inconclusive`
([ADR-0010](../adr/0010-separate-observation-from-verdict-and-default-to-high-confidence.md)).
An escalation that succeeds against the emulator says the policy is suspect; one that
fails does not say the policy is safe, because a stricter emulator than the provider
would produce exactly that false PASS.

## Confinement

The emulated provider is a lab member like any other target, and the egress-less network
([ADR-0006](../adr/0006-guarantee-safety-in-independent-layers.md)) means redstep cannot
reach a real provider's IAM to act on it in the first place.

## References

- ATT&CK: [T1098 Account Manipulation](https://attack.mitre.org/techniques/T1098/) (cloud sub-techniques: Additional Cloud Credentials, Additional Cloud Roles)
- CWE: [CWE-269 Improper Privilege Management](https://cwe.mitre.org/data/definitions/269.html)
- OWASP: no application-layer category (ADR-0016 allows unmapped).
