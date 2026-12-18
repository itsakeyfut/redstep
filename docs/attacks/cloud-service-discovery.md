---
name: Cloud Service and Infrastructure Discovery
slug: cloud-service-discovery
attack: [T1526, T1580]
owasp: []
cwe: []
targets: [cloud]
capability: none
---

# Cloud Service and Infrastructure Discovery

## Summary

Once an attacker holds a cloud credential, they enumerate what the account contains and
what services it uses, the instances, storage, databases, functions, networks, and the
permissions on them. It is the cloud equivalent of network service discovery: the map
that tells the attacker what is worth taking and where to escalate.

## Mechanism

The attacker calls the provider's own management APIs (list buckets, describe instances,
enumerate roles and policies) with the credential they hold. Because these are
read-only, intended APIs, the activity is quiet. It is reconnaissance rather than
exploitation, so its witness is the inventory produced, not a changed state.

## How redstep exercises it

Not yet implemented (`capability: none`); targeted for [v0.8.0](../roadmap/v-0-8-0.md)
against an emulated provider's management APIs inside the lab, never a real account
([ADR-0026](../adr/0026-keep-every-target-inside-the-lab-and-emulate-cloud-providers.md)).
It is the cloud counterpart of the in-lab
[network service discovery](network-service-discovery.md), and like that one it produces
an inventory rather than a verdict.

## What a verdict means

Not applicable: discovery yields an inventory, not a Pass/Fail
([ADR-0010](../adr/0010-separate-observation-from-verdict-and-default-to-high-confidence.md)).
The inventory describes the emulated provider, not any real account.

## Confinement

The emulated provider is a lab member like any other target, and the egress-less network
([ADR-0006](../adr/0006-guarantee-safety-in-independent-layers.md)) means redstep cannot
reach a real provider's APIs.

## References

- ATT&CK: [T1526 Cloud Service Discovery](https://attack.mitre.org/techniques/T1526/) and [T1580 Cloud Infrastructure Discovery](https://attack.mitre.org/techniques/T1580/)
- Related: [Network Service Discovery](network-service-discovery.md), the in-lab, network-layer counterpart.
- OWASP: no application-layer category (ADR-0016 allows unmapped).
