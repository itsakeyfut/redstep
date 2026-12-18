---
status: "accepted"
date: 2026-12-18
decision-makers: the author
---

# Keep every target inside the lab, and emulate cloud providers rather than reach a real one

## Context and Problem Statement

[ADR-0013](./0013-handle-only-what-can-be-both-mocked-and-run-for-real.md) gave every
workload kind two backends, a mock and a real one, and counted a real AWS, Azure or GCP
account and the developer's own cluster among the real backends. That made
[v0.8.0](../roadmap/v-0-8-0.md) carry what its own risk section calls the project's
hardest safety question: a real cloud account is real infrastructure, and reaching it is
the off-scale failure the isolation model
([ADR-0006](./0006-guarantee-safety-in-independent-layers.md),
[ADR-0011](./0011-enforce-boundaries-by-membership-and-self-check-before-any-test.md))
exists to prevent. Before any of v0.8.0 is designed, decide whether redstep reaches a
real provider at all, and what a result obtained against an emulator is allowed to mean.

## Decision Drivers

* An action that escapes the lab is off CLAUDE.md's scale. A design that only *forbids*
  reaching a real account, by policy or by an authorization file, is weaker than one in
  which there is nothing outside the lab to reach.
* A cloud attack's outcome is often decided by the provider's internal logic, above all
  IAM policy evaluation. An emulator reproduces that logic imperfectly: as of 2026-12,
  LocalStack's IAM enforcement is off by default and a paid feature, and Moto describes
  its own IAM enforcement as very basic (sources in
  [the landscape survey](../research/security-testing-landscape.md)). A verdict that
  rests on that logic can be a false PASS (CLAUDE.md row 6).
* Many cloud attacks a developer can fix in their own code do not rest on that logic. In
  SSRF to the instance metadata service, what is tested is the application's flaw and
  whether IMDSv2 is required, and an in-lab metadata service reproduces both faithfully.
* One developer maintains this. Whatever stands in for a provider has to be something
  that can be maintained, not a reimplementation of three clouds.

## Considered Options

* Option 1: keep ADR-0013, a mock backend by default and a real provider as an
  authorized opt-in.
* Option 2: emulators only, every target inside the lab, with a verdict cap on results
  that rest on emulated provider logic.
* Option 3: write redstep's own emulators, reproducing each provider's interface and
  imagining its internals.
* Option 4: emulators for attacks, plus read-only calls to the real provider (the IAM
  policy simulator, IAM Access Analyzer) to judge what an emulator cannot.

## Decision Outcome

Chosen: Option 2. **Every target redstep attacks runs inside the lab it creates.**
There is no real-provider backend and no backend that reaches the developer's existing
infrastructure, for any workload kind:

| Workload | Backed by | Inside the lab |
|---|---|---|
| Linux containers | Docker, as today | yes |
| Cloud (AWS, Azure, GCP) | existing emulators (LocalStack, Moto, Azurite, the GCP emulators, an in-lab instance metadata service) | yes |
| Kubernetes | a local cluster (kind, k3d) | yes |
| Windows and Active Directory | a light simulation or a local VM | yes |
| Infrastructure as code | the definitions themselves | no network reach |

A workload kind may still have more than one backend, for example a light simulation and
a heavier local VM for Active Directory, but every backend is in the lab. Wireless and
physical attacks stay a declared non-goal, for ADR-0013's reason: they cannot be
reproduced in a software-defined lab at all.

**What an emulated result may mean.** A cloud technique is classified by what decides
its outcome:

* **Application-decided.** The outcome is decided by the target application or its
  configuration, and the emulated cloud is only what the attack reaches afterwards.
  Example: SSRF to the metadata service, then reading the credentials it returns. These
  produce Pass and Fail as any other check does.
* **Provider-decided.** The outcome is decided by the provider's own authorization or
  policy logic. Examples: IAM privilege escalation, a bucket policy, a service control
  policy. An observation that rests on the emulator's reproduction of that logic is
  recorded at less than `High` confidence. ADR-0010's fail-closed default then judges it
  `Inconclusive` unless a test opts down explicitly.

The evidence records which backend produced each result, so an emulated result is never
read as a statement about a real account.

### Confirmation

Nothing yet: the Environment Provider and the cloud backends are v0.8.0. When they are
built, two guards are to exist:

* The Environment Provider has no variant that reaches a real provider or existing
  infrastructure. That is held by its absence; adding one requires superseding this
  record.
* A test that a provider-decided observation from an emulated backend judges
  `Inconclusive` under the default expectation. Mutation: record it at `High`
  confidence, and the test must fail.

### Consequences

* Good: the off-scale failure has nowhere to happen. There is no real account in reach,
  so the authorization opt-in, the credential handling, and the risk-tier gate for a real
  backend that v0.8.0 would have needed are no longer required.
* Good: the attacks a developer most needs, an application flaw that reaches cloud
  credentials, are tested faithfully and cheaply in CI.
* Bad: provider-decided techniques (IAM privilege escalation among them) cannot reach
  Pass or Fail. They remain visible as Inconclusive rather than being answered.
* Bad: redstep cannot see what is actually deployed, including drift and forgotten
  resources. That stays the job of posture and attack-path tools.
* Bad: redstep depends on emulator projects whose terms change. LocalStack has required
  an auth token since 2026.03 and gates IAM enforcement behind a paid tier. The backend
  has to stay swappable.
* What would reverse this: an emulator whose authorization logic is shown to match the
  provider's would lift the Inconclusive cap for the techniques it covers (a superseding
  record, not a reversal of the in-lab rule). A safety design that made reaching a real
  account as contained as the lab would reopen Option 1.

## Pros and Cons of the Options

### Option 1 (mock by default, real provider by opt-in)

* Good: a near-production check against what is actually deployed.
* Bad: an action that can reach real infrastructure, contained by authorization and
  policy rather than by the absence of a route. This is the failure the project refuses
  to weigh against other benefits.

### Option 2 (emulators only, verdict cap)

* Good: the lab's guarantee holds for every workload, and the verdict says honestly where
  the emulator's fidelity ends.
* Bad: no answer for provider-decided techniques, and no view of deployed reality.

### Option 3 (redstep's own emulators)

* Good: no dependence on third-party emulators.
* Bad: a test against imagined internals tests the imagination, not the provider. Where
  the imagined logic is stricter than the real one, it reports safety that does not
  exist. Building and keeping three providers in step is beyond one developer's
  sustainable effort ([mvp.md](../roadmap/mvp.md)).

### Option 4 (emulators plus read-only real-provider calls)

* Good: the provider's own logic judges IAM questions, without attacking anything.
* Bad: it still reaches a real provider from the lab, with real credentials. Being
  read-only makes it safer, but it reopens the route that Option 2 closes.

## More Information

Supersedes [ADR-0013](./0013-handle-only-what-can-be-both-mocked-and-run-for-real.md):
its platform reach and its wireless non-goal are carried forward here, and its real
backends are dropped. Serves [v0.8.0](../roadmap/v-0-8-0.md) and
[v0.9.0](../roadmap/v-0-9-0.md). The verdict cap is an application of
[ADR-0010](./0010-separate-observation-from-verdict-and-default-to-high-confidence.md),
not a new verdict rule. The emulator facts it rests on are in
[the landscape survey](../research/security-testing-landscape.md),
section 10.5.
