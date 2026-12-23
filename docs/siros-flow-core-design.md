# siros-flow-core — Design Document (DRAFT v0.3 — for iteration)

Status: **draft for discussion.** Nothing here is settled until the open
questions (§14) are worked through. Modeled on the issuer-core design doc;
§-numbers are this document's own.

Revision 0.3 (2026-11-09) applies the owner's decisions on the v0.2
review notes: **the name is `siros-flow-core`** (a business wallet is one
deployment); **comparisons are plugin-only except where they are 100%
unequivocal** (key comparison is the one built-in, §8.2); **holding
belongs in `siros-wallet-core`**, with a new PKCS#11-backed
`siros-wallet-headless` providing the WMP-facing headless holder and
`siros-wscd-manager` growing the PKCS#11 plugin for direct HSM binding
(§7). The old Go CLI attempt (`go-siros-cli`) is archived.

Revision 0.3 also adds the **founding-repo scope** (owner, 2026-11-09):
flow-core ships **early, very simple flows** as definitions —
`ehic-pid-presentation` (present a PID, issue the EHIC with the subject
from the PID's verified claims — the Mode B shape) is the first — and
the hard-coded presentation flows in issuer-core (Mode B §7.3, the
§6.5 pre-auth binding) are **migration candidates**: once flow
definitions front them for flow-core deployments, the hard-coded paths
retire behind their own config gates (§14 Q12).

Revision 0.2 (2026-11-09) was a review pass over v0.1. Corrections whose
source is checkable (ADR 002, the WE BUILD PoA schema, the WMP spec,
verifier-core's API) are applied in the text. Points that need the
owner's decision are left as **Review note** callouts rather than decided
silently; §14 lists them. The convention: a callout is a question, the
surrounding text is the proposed answer.

---

## 1. Summary

flow-core is the **flow orchestration layer** (a business wallet is one deployment of it): a component that
runs configurable business logic — flows that involve **authentication,
verification, and issuance** — over a set of primitives, embedding
`siros-issuer-core` and `siros-verifier-core` as libraries.

The term "business wallet" (WE BUILD usage) covers the combined features
of an issuer, a wallet, and a verifier, **plus an orchestration layer** on
top of the three. flow-core is that orchestration layer. A business wallet
also groups multiple wallet instances via WMP; WMP is the carrier for
that instance orchestration and one of flow-core's wallet-facing carriers
(§7) — the employee's personal PID wallet is reached over OpenID4VP /
OpenID4VCI deep links or the DC API, never WMP.

What flow-core is **not**:

- not a general workflow engine — the flow language is deliberately
  **non-Turing-complete** (§5);
- not a second implementation of any protocol — every cryptographic
  verb (present, verify, sign, issue) is a library call into a core;
- not a trust decision point — all trust is go-trust's (§9);
- not a place where subject data transits in plaintext (§10);
- not a derivation point for pseudonyms or any subject identifier — the
  wallet derives, flow-core compares (§8).

---

## 2. Background and motivation

### 2.1 The flows neither core covers

The issuer-core session state machine covers *one credential, one wallet,
one redemption*. The verifier-core request/response covers *one
presentation, one verifier session*. Real business flows compose both,
across roles, with data movement between the steps:

1. **Company-bound SCA:** present a PID **and** a PoA (or EUCC) in one
   transaction; check the PoA is **bound to the PID's subject**; issue an
   SCA bound to the company. Neither core performs the cross-credential
   check, and the issuance subject derives from *two* presentations.
2. **Identity-bound EUCC:** an identity-bound session (the business
   wallet knows who its user is); present a PID; issue an EUCC **only if
   the PID's identity is the same identity the session knows**.
3. **Payment receipt:** present a PoA and an SCA (direct payment); issue
   a Payment Receipt attestation over the payment facts.
4. **Token-sourced attestation:** extract claims from a SAML or OIDC
   token (an enterprise IdP login) to generate an attestation — and
   request a PID presentation as part of the same flow.

Each of these is a *sequence*: request presentation(s) → verify →
cross-check → derive subject data → issue → notify. Sequencing is policy,
not protocol: it belongs in **configuration**, over **primitives**, with
the cryptography in libraries. That is flow-core.

### 2.2 Precedents inside the family

- issuer-core's **Mode B** already embeds verifier-core in-process for a
  presentation-then-issue sequence — but hardcoded to exactly one shape
  (present PID → bind session → mint code). flow-core generalizes the
  *composition*, not the cryptography.
- The **ZK rulebook layer** (issuer-core §8.3) already answers "configure
  behavior with minimal code changes" for derivations: rulebooks are
  TOML data over a derivation vocabulary. flow-core applies the same
  discipline to *flows*: flow definitions are data over a step
  vocabulary (§5–6).
- **pyFF/goFF** answer it for pipelines: a linear sequence of
  closed-vocabulary actions over a working set, with bounded `fork`/`map`
  sub-pipelines, labels, and `end` — fifteen years of federation-ops
  proof that a *small, closed* action vocabulary beats an embedded
  scripting language. flow-core's flow language is that shape (§5).

### 2.3 WE BUILD context

The WE BUILD consortium's BU/PA-group flows are the concrete demand
(complex-flow documentation lives in the `webuild-consortium` BU and PA
repositories; "business wallet" there means exactly issuer+wallet+verifier
plus orchestration). The architecture ADRs relevant here:

- **ADR 002 (identity matching):** cross-border identity matching is
  **deterministic**: PID `id` and a new `nonce` are both mandatory and
  both generated by the PID Provider; the **wallet** derives from the
  nonce a stable pseudonym unique to the identity *and* the relying
  party; the derivation mechanism and its lifecycle are "defined
  separately"; name/date-of-birth matching is explicitly rejected as
  probabilistic. Two consequences shape §8: flow-core's checks are exact
  math, never heuristics; and the nonce is a wallet-side value, so
  flow-core **never derives** a pseudonym from presented claims — an RP
  holding the nonce could compute every other RP's pseudonym. flow-core
  compares a pseudonym the wallet presents.
- The BU/PA rulebooks (attestation-rulebooks-catalog) are the source of
  the concrete credential definitions flows will reference.

---

## 3. Goals and non-goals

### 3.1 Goals

1. **Flows as data over primitives.** A flow definition is a document in
   a non-Turing-complete language (§5) interpreted by a fixed engine.
   Adding a new business flow = writing a flow definition + possibly a
   plugin — not forking the engine.
2. **A closed primitive vocabulary** (§6) that closes over §2.1's flows
   and the obvious near-term extensions, with the same exit criterion as
   the rulebook layer: *a new flow needs no engine changes unless it needs
   a new primitive*.
3. **Pluggable carriers, WMP for instance orchestration** (§7): a
   wallet-facing step rides the carrier its target speaks — deep link /
   QR, the W3C DC API, or WMP; the business wallet's instance-grouping
   selects which WMP instance(s) a step addresses.
4. **Deterministic identity-binding checks** (§8) as first-class
   primitives — the cross-credential glue (PoA↔PID, session↔PID) the
   flows need.
5. **The security disciplines carry up a level unchanged** (§10):
   sealed subject data, PII never in logs/errors, fail-closed trust,
   stable machine-readable refusal codes.

### 3.2 Non-goals

- **No general computation.** No loops, no recursion, no
  expression-language escape hatch. Conditional logic is declarative
  matchers; iteration is bounded `map` over a list known at
  flow-definition time. If a flow needs real computation, it needs a
  plugin (which is code, reviewed as code).
- **No second protocol implementations.** OID4VCI, OID4VP, DCQL, COSE,
  status lists: library calls. flow-core never re-does JOSE.
- **No trust logic.** The PDP owns every allow/refuse (§9); flow-core
  constructs the evidence.
- **No UI.** The business wallet frontend is a separate concern; flow-core
  exposes the same SSE/event surface shape issuer-core does (§8.6), and
  carrier messages.

### 3.3 Explicit scope guards

- A flow definition **cannot** import code, reference files outside its
  plugin allowlist, or call endpoints outside its configured targets.
- A plugin **cannot** be defined in a flow document; plugins are
  deployment config + reviewed code.
- The engine **rejects** unknown step kinds, unknown matchers, unknown
  encodings — fail-closed with stable codes, exactly as the circuit
  catalog does.

---

## 4. Architecture

### 4.1 Component overview

```
                   ┌─────────────────────────────────────────┐
                   │                flow-core                   │
                   │                                         │
 business wallet ──┤  flow language  ──▶ flow engine ──┐      │
 frontend (SSE)    │  (definitions)     (interpreter) │      │
                   │        │                        │      │
                   │  FlowStore (trait)               ▼      │
                   │        │              ┌──────────────┐│
                   │        │              │  primitives   ││
                   │        │              └──────────────┘│
                   │                       │        │       │
                   │        ┌──────────────┘        │       │
                   │        ▼                       ▼       │
                   │  siros-verifier-core    siros-issuer-core
                   │  (present, verify)      (issue, sign, status)
                   │        │                       │       │
                   │        └───────── go-trust ────┘       │
                   │                  (PDP)                │
                   └─────────────────────────────────────────┘
                        ▲                                │
                        │ carriers: deep link / DC API / WMP
                   wallet instances (personal/business) ──┘
```

- **Flow engine:** loads definitions, instantiates flows, sequences
  steps, owns flow state, emits events. One engine, many definitions.
- **Primitives:** step-kind implementations (§6), each a small, tested
  unit calling core/PDP/plugin surfaces.
- **FlowStore:** pluggable persistence (§8.3) — in-memory reference,
  MongoDB production; same trait discipline as `SessionStore`.
- **Carriers:** the wallet-facing transports (§7) — deep link / QR and
  the DC API through the cores' existing request builders, WMP through a
  `wmp.flow.*` adapter.

### 4.2 Repository layout (proposed)

New repo `sirosfoundation/siros-flow-core`:

```
siros-flow-core/
├── docs/siros-flow-core-design.md     # this document
├── src/                             # sans-I/O flow core
│   ├── lib.rs
│   ├── language.rs                  # definition parsing + validation
│   ├── engine.rs                    # the interpreter + flow state machine
│   ├── binding.rs                   # deterministic binding checks (§8)
│   ├── context.rs                   # the working set (§5.3)
│   └── error.rs                     # stable refusal codes
├── service/                         # deployable binary
│   ├── src/
│   │   ├── primitives/              # step-kind impls calling the cores
│   │   ├── plugins/                 # fetch/token/notify provider traits + impls
│   │   ├── carriers/                # deeplink.rs, dcapi.rs, wmp.rs (§7)
│   │   ├── store.rs / mongo_store.rs
│   │   └── vault.rs                 # reuse issuer-core vault shape
│   └── tests/
├── flows/                           # reviewed flow definitions (fixtures + shipped)
└── testdata/
```

The sans-I/O split mirrors the issuer-core discipline: the language, the
engine's transition logic, the binding checks, and the context are pure
and testable without I/O; effects cross primitive boundaries only.

### 4.3 Embedding vs deploying the cores

**Recommended: embed in-process** (library calls into both cores), as
Mode B already does. Deployment alternatives (sidecar HTTP to
issuer/verifier services) are config-selected but not the reference path —
in-process keeps subject data off the network between flow steps, which
is a load-bearing privacy property (§10).

---

## 5. The flow language

### 5.1 Shape (pyFF/goFF-inspired)

A flow definition is a **pipeline**: a linear document of steps over a
working set. goFF runs the same pipeline YAML as pyFF — the portability
lesson matters here: the language is small enough to be *stable*, and
definitions are data that outlive engine versions.

```yaml
# flows/company-sca.yaml — §2.1 flow 1, as an illustration
flow: company-sca
description: >
  Present PID + PoA, check the PoA binds to the PID's subject,
  issue a company-bound SCA.

context:
  issuer: https://bw.example.org           # who we act as
  audience:  https://bw.example.org/flows/company-sca

steps:
  - presentation:
      id: pid-and-poa
      request:                             # DCQL; one transaction
        credentials:
          - id: pid
            format: dc+sd-jwt
            meta: { vct_values: [urn:eudi:pid:1] }
            claims: [{ path: [id] }, { path: [given_name] }, { path: [family_name] }]
          - id: poa
            format: dc+sd-jwt
            meta: { vct_values: [urn:ewb:poa:1] }
            claims:
              - { path: [attorney_full_name] }
              - { path: [company_statutory_full_name] }
              - { path: [euid_reference] }
      require: [pid, poa]

  - bind:
      id: poa-attorney-is-pid-subject
      primitive: claim-equals                              # deterministic (§8)
      left:  { step: pid-and-poa, credential: poa, path: [attorney_pid_id] }  # (!) placeholder, see note
      right: { step: pid-and-poa, credential: pid, path: [id] }
      on_mismatch: fail

  - issuance:
      credential: urn:ewb:sca:1
      subject:
        from: { step: pid-and-poa, credential: pid }       # base subject = PID claims
        merge:
          company: { step: pid-and-poa, credential: poa, path: [company_statutory_full_name] }
      notify: [wallet]
```

> **Review note (2026-11-09) — the headline flow's binding is not yet
> expressible.** The `bind` step above assumes the PoA identifies its
> attorney by the PID `id`; `attorney_pid_id` is a placeholder, no such
> claim exists. The WE BUILD PoA as deployed
> (`sirosid-dev/fixtures/vc-presentation-requests/eu_business_wallet.yaml`)
> identifies the attorney by `attorney_full_name` only — no key, no
> identifier. v0.1 used `same-key` here (PoA holder key = PID `cnf`);
> under the ARF every attestation carries its own key, so a PoA and a
> PID sharing a holder key is the exception, not the strongest check.
> The honest binding against today's credential is a name comparison,
> which is what ADR 002 rejects and which needs the string composition
> §5.4 forbids. **RESOLVED (owner, 2026-11-09, §14 Q11):** (b) is the
> general mechanism — a `rule-match`-on-names **reference plugin**,
> labelled as probabilistic identity evidence (comparisons are
> plugin-only except where 100% unequivocal, §8.2). The rulebook ask
> (a) — the representative's PID `id` or RP-scoped pseudonym — is
> tracked as a WE BUILD rulebook change; when it lands,
> `pseudonym-equals` replaces the names plugin in this flow and the
> engine does not change.
>
> **Owner decision (2026-11-11): a company SCA is just an SCA.** No
> special "company SCA" credential type is registered anywhere — the
> flow's issuance targets whatever SCA type a deployment's registry
> carries; `urn:ewb:sca:1` remains the local fixture shape and no
> registry registration is owed.

> **Landed (P-bw2).** `flows/company-sca.yaml` is this resolution,
> fixture-backed end-to-end (`company_sca_e2e.rs`): ONE transaction,
> TWO DCQL queries (PID + PoA) in one `vp_token`, the two
> `rule-match` binds' rules arriving as TWO flow inputs
> (`attorney_rule`, `subject_rule`) built from one session record.
> Two inputs, not one: the ported vc semantics make an absent claim
> a mismatch, so a single rule naming the PoA's
> `attorney_full_name` would fail against the PID — the credentials'
> name shapes differ, so the rules do. The wrong attorney refuses
> the walk (`bind_mismatch`, the instance `failed`); the SCA issues
> over the merged subject (the PID's identity claims + the PoA's
> company) and the catalog's claim building filters to the SCA
> schema's paths.

Read it as: *steps transform a working set; matchers select what a step
sees; nothing computes.* The schema details follow in §5.2–§5.3.

### 5.2 What the goFF/pyFF shape actually teaches

Reading the goFF examples beyond the minimal one: `load` is not a
privileged header — `finalize-aggregate.yaml` interleaves load/select pairs
mid-pipeline, aliasing each source's snapshot (`select as /swamid`) and
selecting from aliases later (`/swamid!//…`); `mdq-server-pipeline.yaml`
scopes the entire pipeline under `when update:` with three sibling `fork:`
bodies each carrying nested sub-pipelines; `fork-idp-sp.yaml` forks twice
and continues after. The pipeline is a **flat sequence of heterogeneous
steps with scoped control wrappers and named working-set snapshots** —
exactly the shape flow-core needs, minus XML:

- **steps interleave freely** — a `presentation` step can appear before
  *and* after an `issuance` step in one flow (present PID → match → issue
  → present the issued credential onward is a real flow shape);
- **`as`-style aliases** name a step's results for later reference
  (`store as /company` ↔ our step-id context keys — same idea; step ids
  are the v1 names, `as` is not in v1, §14 Q9);
- **`when:` wrappers scope** a body by mode/condition (the `when:`
  conditions flow-core needs are match-results and flow modes, not pyFF's
  request-scoped ones — goFF deprecated those);
- **`fork:` runs isolated sub-pipelines** over copies of the context —
  bounded, with a documented sandbox discipline (changes don't leak
  out). The shape to port *if* a flow needs it; not a v1 construct
  (§5.4, §14 Q9).

### 5.3 Language decision (pinned)

**Resolved (2026-11-08):**

- **Flow definitions are YAML.** The goFF/pyFF precedent is decisive:
  the pipeline shape is a *top-level list of heterogeneous maps*
  (`- presentation: …` / `- bind: …`), with control wrappers
  (`when:`, `fork:`, `map:`) nesting bodies under a key — natural
  YAML, awkward TOML (`[[steps]]` + dotted-path child tables read
  flat and re-parent painfully). Definitions are human-authored
  *policy documents people argue about*: nesting and inline comments
  win. The YAML footgun class (no/1:30/Norway) is mitigated by the
  strict schema — fail-closed unknown-kind refusals, typed scalars
  (§5.4).
- **Deployment config stays TOML.** Plugins, allowlists, provider
  endpoints, store settings — the family convention
  (`[zk.rulebooks.<name>]` etc.) unchanged.
- **The schema is defined as a JSON tree.** YAML and TOML are two
  frontends to one parsed-document schema; a flow definition parses to
  a typed JSON document which the loader validates against the
  language schema. Future-proofs *generated* definitions (emit JSON or
  YAML), makes the language schema itself a JSON(-Schema-like) artifact,
  and keeps the engine frontend-agnostic (the §5.1 sketch maps 1:1).

### 5.4 Non-Turing-complete by construction

The language offers exactly these control constructs, all bounded:

- **linear steps** — always run in document order;
- **`map:`** — bounded iteration over a *list in the context*, not over
  computed output (goFF's `map` shape: per-item sub-pipeline, isolated
  snapshot, side effects per item);
- **`when:` matchers** — declarative preconditions on a step (string/set
  membership, presence, equality — the same matcher vocabulary everywhere,
  no expressions);
- **`end:`** — early flow-stop (goFF/pyFF `break`/`end`).

**Not in v1** (resolved 2026-11-09, §14 Q9): `fork:` and `as` aliases.
Step ids are the only names; a flow that needs an isolated sub-pipeline
is the signal to add `fork:` in a later language version, not to
emulate it.

Explicitly absent: variables, arithmetic, string interpolation, loops
over runtime-computed collections, recursion, user-defined functions. A
definition that needs any of them is asking for a **plugin primitive**
(§6.7), which is reviewed code with tests — the same boundary the ZK
layer draws ("a rulebook translates to code *and sometimes config*, or
both").

Three schema rules that fall out of the above:

- **Paths are DCQL claims-path arrays**, never dotted strings. mdoc
  namespaces contain dots (`org.iso.18013.5.1`), so a dotted
  `pid-and-poa.poa.company` is ambiguous the moment a flow touches an
  mdoc. A context reference is a typed object — `{step, credential,
  path: [...]}` — with the `path` semantics the `presentation` step's
  DCQL request and the TS11 catalog already use; the format-aware
  lookup is issuer-core's `lookup_claim_path` (mdoc literal namespace
  key first, SD-JWT nested).
- **Mismatch handling is explicit.** A `bind` step carries
  `on_mismatch: fail | record` (default `fail`): `fail` ends the flow
  with the primitive's refusal code; `record` writes `matched: false`
  for a later `when:` to branch on. Branching is visible in the
  definition, never implied.
- **Every definition carries `language_version` and has a content
  digest.** Unknown versions are refused at load (the circuit-catalog
  discipline). The digest travels in the PDP evidence (§9) so policy
  can pin reviewed definitions, the way it pins circuits.

### 5.5 The working set (context)

pyFF's working set is the entity selection; flow-core's is the **flow
context** — a typed document the engine owns:

- **inputs** (fixed at flow start): flow id, initiating session identity
  (when the business wallet knows its user), carrier target / WMP
  instance selector, caller-supplied parameters;
- **presentation results**, keyed by step id: each entry carries the
  *verified claims* (as a claims object, format-tagged), the holder key
  (`cnf`/`DeviceKey`), and the credential identifiers presented;
- **derived values** written by steps (`store`, `token`, `fetch`);
- **issuance refs**: session ids / offer URIs created by `issuance`.

The context **is** persisted between steps — a `presentation` step waits
on a human, a deferred `issuance` can wait days — so "in memory only" is
not a property it can have. The property it has is a **clear/sealed
split** of the `FlowStore` record (§8.6). In the clear: flow id,
definition digest, step cursor, per-step state, armed response handles,
timestamps, and bind verdicts (`matched`, primitive name, parameters —
never values). Sealed under a per-flow data key in the vault: everything
subject-shaped (presentation claims, holder keys, derived values, caller
inputs). The engine unseals into memory for one step and re-seals; the
plaintext context is never logged and never leaves the process (§10).

## 6. Primitives (the step-kind vocabulary, v1)

Each kind is a primitive: implemented once, tested against a core-level
oracle, usable in any flow. **Closures over §2.1:**

| kind | does | calls | §2.1 flow |
|---|---|---|---|
| `presentation` | build a DCQL request, send it over the step's carrier, collect + verify responses | verifier-core `create_request`/`process_response` | 1,2,3,4 |
| `bind` | deterministic identity-binding checks (§8) | local (context only) | 1,2 |
| `issuance` | create an issuance session over derived subject data | issuer-core session API (in-process) | all |
| `token` | extract claims from a verified JWT-shaped token (OIDC ID token, JWT assertion) | plugins (§6.7) | 4 |
| `fetch` | call an external API for supplementary data | plugins | 3,4 |
| `store` | write a derived value into the context | local | all |
| `notify` | emit a carrier message / SSE event | carrier adapter | all |

Two rules keep the vocabulary honest:

1. **A primitive never decides trust.** `presentation` verifies
   cryptography; the *acceptability* of a presented credential is a PDP
   call the engine makes on the primitive's evidence (§9). `bind`
   performs *math* on context values — it refuses mismatches, it does not
   consult policy.
2. **A primitive never invents data.** Output shapes are fixed by the
   kind; a step cannot reshape context arbitrarily (`store` writes a
   value under a declared key, with a declared encoding).

### 6.1 `presentation`

- Declares one or more DCQL **credential queries** (derived from the
  flow's credential ids, or explicit DCQL for the odd cases).
- One **transaction** per step: multi-query presentations ride one
  OID4VP request/response, so the "PID and PoA presented together"
  guarantee is cryptographic (one nonce, one audience, one key-binding
  proof per credential) rather than sequential. Multiple `presentation`
  steps in a flow are *separate* transactions — flows that need
  cross-presentation same-party guarantees add a `bind` step. Note what
  one transaction proves: the same wallet answered both queries. It
  does not prove the two credentials describe the same subject; that is
  `bind`'s job.
- Verification is verifier-core in-process; trust in each presented
  credential goes to the PDP (`permit_presentation`, the Mode B pattern),
  fail-closed.
- **Correlation** is the opaque challenge handle in the request's
  `response_uri` (the Mode B `challenge_handle` pattern) plus the
  nonce/audience the wallet signs into the key-binding proof. There is
  no DPoP here: DPoP binds a wallet key to a *token endpoint*, which a
  presentation step does not have. Mode B needs DPoP only because the
  same wallet later redeems a code at `/token`. (v0.1 had DPoP "riding
  WMP the same way it rides Mode B's challenge"; that was a category
  error.)
- The carrier (§7) decides how the request reaches the wallet: a
  `request_uri` in a deep link / QR, a DC API request (verifier-core's
  `create_dc_api_request`), or a WMP `oid4vp` flow start carrying
  `request_uri_ref`. The response path is OID4VP's own in every case:
  `direct_post.jwt` (the DEFAULT — the response is a JWE to the
  request's ephemeral key) or the plain `direct_post` mode (LANDED,
  per-step opt-in): the wallet's `vp_token` + `state` form rides TLS
  to the `response_uri` with no JWE layer. The plain mode's
  confidentiality tradeoff is stated VISIBLY in the definition (the
  reviewed file says what the response gives up); the modes never
  cross — a plain answer to an encrypted request and a JWE to a plain
  one both refuse. The wallet pair deployed on gdc completes the plain
  mode today; the encrypted mode waits on its frontend's
  response-encryption branch — the shipped
  `ehic-pid-presentation-plain` twin exists so the drill runs
  end-to-end against the current pair.
- **Dependency — RESOLVED (P-bw2):** the documented restriction holds —
  multi-query presentations are plain `credentials` arrays (two
  queries, one `vp_token`, proven end-to-end by `company-sca`);
  verifier-core keeps refusing DCQL `credential_sets`, and so does
  flow-core (§5.1: `require` is the flow's own all/any discipline, not
  DCQL's).

### 6.2 `bind` — see §8.

### 6.3 `issuance`

- Creates an **issuer-core session in-process** (the same session
  record, store, and state machine — not a second issuance path).
- Subject data derives **declaratively** from the context: a `from`
  (base presentation) plus a `merge` map (context paths → claim paths).
  No computation, no plugins — a mismatch of shapes is a refusal at
  definition-validation time where checkable, at runtime otherwise.
- **Start-time validation (issue #11, added 2026-12-04):** a
  deployment embedding its issuer validates every flow's `credential`
  ids against the **loaded catalog at flow START** — a flow the
  deployment cannot complete refuses with the same stable
  `unsupported_credential` token the session-create refuses with,
  before any wallet interaction (no request arms). Per-start, not
  per-boot, deliberately: a deployment may ship flows whose
  credentials only other catalogs carry (the repo's own demo set
  does), and each such flow refuses at *its* start while the
  deployment keeps serving what it can complete — a boot refusal
  would make the shipped set undeployable on the reference
  deployment. External-issuer deployments have no local catalog: the
  backend's own loud refusal is the backstop (live-proven on gdc —
  issue #11's decider: the 0-match 404).
- The pre-auth offer or authorization challenge rides the step's
  carrier back to the target wallet (§7): a credential-offer deep link /
  QR, or a WMP `oid4vci` flow start carrying `credential_offer_uri`.
- Rate limiting, retention, sweeping: issuer-core's machinery, reused,
  not reimplemented.

### 6.4 `token`

A verified JWT-shaped token → claims: an OIDC ID token, an RFC 7523
assertion, an enterprise IdP's JWT. The token arrives via a carrier
message (a business system presenting its IdP assertion) or as a flow
input. Plugin-verified (signature, audience, freshness windows — the
checks `verify_private_key_jwt` performs in issuer-core, generalized),
claims into the context under the step id. **The plugin trait is the
reviewed code; the flow only references the plugin by name.**

**SAML is out of the Rust core.** XML-DSig verification is a different
attack surface (canonicalization, XXE, signature wrapping) and v0.1's
"the same checks as `verify_private_key_jwt`" understated it. An
integrator that already runs a SAML SP asserts the user the way
issuer-core Mode A already allows — the flow consumes the integrator's
assertion as a flow input. §2.1 flow 4 is therefore "integrator-asserted
identity + PID presentation", not a SAML parser in flow-core.

### 6.5 `fetch`

External API → context value. Bounded: config-selected provider by name,
timeout, response-size budget, **no subject data out** unless the
provider's config declares it (the PII-flow audit discipline, §10). The
step declares its **inputs** (the context paths it may send) as well as
its output key, so the PII flow of a definition is checkable at load
time from the definition and the provider allowlist alone, not only at
runtime. Fail-closed on error — a failed fetch fails the flow step,
never silently continues.

### 6.6 `store` / `notify`

`store` writes a context value under its step id — the one addressing
discipline for derived values (§5.5): a `store`/`token`/`fetch` step's
output is keyed by its id, and later steps reference it
`{step: <id>, path: [...]}` (a `credential` member on such a ref is a
definition error — derived values are not presentations). `notify`
(**LANDED, v1**) emits a typed event: a stable kind token plus an
optional definition-authored message LITERAL (a context ref here
refuses at load — events are narration, and context values never leave
the process, §10.1, nor ride event surfaces, §10.2). The events ride the
CLEAR part of the record (kinds, authored text, step ids, timestamps —
never values); the status read reports them, and
`GET /flows/{instance}/events` streams them as typed SSE for the
embedding frontend (resumable via `Last-Event-ID`; the stream polls
the store until the instance is final — the store trait unchanged).
The WMP carrier at P-bw4 is the instance audience's delivery — the
"one state machine, two audiences" shape again.

### 6.7 Plugins

`token`, `fetch`, and any future exotic primitives take **plugins**:
`trait FlowPlugin` with a small surface (name → invoke(context) →
value). Plugins are *code*: reviewed, tested, allowlisted in deployment
config. A flow definition referencing a plugin not in the allowlist is a
startup refusal. This is the deliberate Turing-completeness escape
hatch: **code stays code, config stays config** — the same boundary the
ZK rulebook layer draws.

---

## 7. Carriers; WMP as the instance-orchestration carrier

v0.1 said "WMP is **the** wallet-facing carrier, not a side-channel".
That conflated three relationships with different protocols and
different data-visibility rules. Stated separately:

| relationship | protocol | flow-core's role |
|---|---|---|
| **(a)** the business wallet's own instances ↔ their backend | WMP, `wmp` profile, `wmp.flow.*` with the openid4x flow types | the WMP **orchestrator** side — or a peer of it (open, below) |
| **(b)** business wallet ↔ another organisation | WMP (`wmp` or `scc` profile), eDelivery | sender / recipient of messages and evidence |
| **(c)** the employee's **personal** PID wallet | OpenID4VP / OpenID4VCI over deep link / QR, or the DC API | ordinary verifier / issuer |

Flows 1, 2 and 4 all involve (c): a third-party EUDI wallet does not
speak WMP. P-bw1 to P-bw3 ship before WMP lands (§13), so a non-WMP
carrier exists by construction. Hence:

- **Carriers are pluggable.** A wallet-facing step names a carrier
  (`deeplink`, `dc_api`, `wmp`) or inherits the flow's default; the
  step's semantics do not change with the carrier. Two of the three
  already exist in the cores (`create_request`, `create_dc_api_request`,
  the offer-URI builders); the WMP adapter is the new code.
- **WMP as carrier means `wmp.flow.*`, not a private scheme.** WMP Core
  §6 defines structured flows with `flow_id`, progress, action,
  complete, error and cancel; the openid4x profile defines the `oid4vp`
  flow (start carries `request_uri_ref` or `dcql_query`) and the
  `oid4vci` flow (start carries `credential_offer_uri`). A flow-core
  presentation step over WMP *is* a `wmp.flow.start` of type `oid4vp`;
  correlation is WMP's `flow_id` plus the OID4VP challenge handle
  (§6.1). v0.1's "flow correlation by challenge handle, generalized"
  reinvented `flow_id`.
- **Orchestration carrier:** the business wallet groups multiple wallet
  instances (personal wallet of the employee, business instance, etc.);
  a flow's **instance selector** routes each WMP-carried step to the
  right instance(s). A flow may present to instance A and deliver the
  issued credential to instance B. WMP identifiers (`did:`,
  `x509:san:dns:`, `ebcore:iso6523:`) name parties, not instances; the
  selector grammar therefore sits on the backend's instance registry
  (the wallet-instance lifecycle), and the selector is an
  **authorisation surface** — who may address which instance is a PDP
  question (§9), not a flow-input convention.

**Two boundaries this section must draw, not assume:**

1. **Verifier role vs orchestrator role.** The openid4x profile forbids
   the orchestrator from learning which credential a wallet chose, how
   many could answer, or which claims were disclosed (`match` result
   §3.3.3, `select_credentials` §3.2.3.1 — closed sets, refusal on any
   extra member). flow-core *as verifier* legitimately receives the
   claims at its `response_uri`. The two roles have opposite
   data-visibility properties. If one process hosts both for the
   business instances, the design needs an explicit internal boundary
   (separate types; no shared context between the orchestrator's flow
   record and the verifier's presentation result).
2. **The holder role — RESOLVED (owner, 2026-11-09): holding belongs in
   `siros-wallet-core`, and flow-core delegates it.** flow-core has no
   holder primitive and never answers an inbound presentation itself;
   it is a **WMP peer** that starts flows on instances. The holding
   architecture, decided with it:
   - `siros-wallet-core` grows a **PKCS#11-backed headless holder** for
     credentials that are not PID-bound — EBW-OID and similar
     attestations whose key lives in an HSM, not on a person's device;
     no code path may require private key material outside the token.
   - A new repo, **`siros-wallet-headless`** (Rust native), embeds
     `siros-wallet-core` and provides the **WMP-based interface to a
     headless holder component** — the server-side wallet instance
     business deployments run.
   - **`siros-wscd-manager` grows a PKCS#11 plugin** at the same time,
     so the headless server wallet does **direct HSM-based binding** —
     distinct from R2PS, which exists precisely because a *personal*
     binding requires human direct presence; the headless path binds
     attestations to HSM-resident keys with no human in the loop.
   - The old Go CLI attempt (`sirosfoundation/go-siros-cli`) is
     archived — superseded by the Rust-native headless line.
   - **One WMP crate, shared**: flow-core (the peer/orchestrator side)
     and `siros-wallet-headless` (the instance side) build on the same
     `wmp-core` (already in `siros-wallet-core/crates`), not two
     implementations.

> The §13 phasing proceeds as v0.2 had it — P-bw1 to P-bw3 are carrier
> (c) and need no holder; P-bw4 (WMP) now lands against
> `siros-wallet-headless` as the instance it orchestrates.

**Naming collision:** the openid4x profile's `match` flow type means
*local credential matching in the wallet*. This document therefore
uses `bind` for identity binding (§8) and never `match` as a step kind.

**Open (§14 Q4):** which WMP profile on which relationship — `wmp` for
(a), `scc` or `wmp` for (b) — and the instance-selector grammar.

### 7.1 The P-bw4 carrier contract, as landed upstream (2026-12-10)

The wallet-core campaign's landing (wallet-core v0.18.1, wscd-manager
v0.15.1, issuer-core v0.12.0) fixed the carrier's upstream contract
before P-bw4 builds against it. Recorded here so the phase lands
against landed facts, not channel memory:

- **The ownership gates (wallet-core #346)**: the carrier's
  start/action/ack surfaces route through `owned_session` — foreign
  and unknown sessions are indistinguishable to the caller
  (wmp-transport §4.3.1). The flow-side adapter speaks the same
  rule: a flow instance rejects a session that does not own it
  without revealing whether the instance exists.
- **The store failure model (wallet-core #348)**: found / not-found /
  backend-error are distinguished through every seam — a store that
  cannot answer never answers not-found. flow-core's `FlowStore`
  already models this (`Result<Option<FlowRecord>>` on every read);
  the carrier's store-backed paths keep the discipline: `Err`
  propagates, never defaults to `None`.
- **The transport auth stack (wallet-core #349)**: the carrier's
  flow-facing WMP endpoints demand credentials; the carrier's config
  fails loud at startup unless the AS trust or the explicit
  `dev_no_as_trust_raw_bearer` dev mode is set — the same
  fail-loud-at-boot posture the embedded issuer's signing config
  takes (§12.1).
- **The openid4x selection shapes (wmp spec #102, adapted repo-wide in
  go-wmp #82 / wmp-js #65)**: `select_credentials` is `{query_id}`
  and nothing else — the wallet keys its recorded selection on the
  oid4vp flow id, so the protocol carries no other key; the match
  result is the closed three-member set (`satisfiable`,
  `satisfiable_query_ids`, `code`); `sign_presentation` carries no
  selection of its own (the wallet answers from the
  `select_credentials` record keyed on the parent flow id — a wallet
  with no recorded consenting action fails the sub-flow with a
  `wmp.flow.error`, not a rejection). `selection_handle` and
  `credentials_to_include` are gone everywhere; the carrier's flow
  surfaces key selections on the flow id.
- **The pins the carrier lands against**: wallet-core v0.18.1,
  wscd-manager v0.15.1 — and the conformance suites rev-pin their
  spec checkouts from day one (the campaign's mid-flight spec merge
  flipped every unpinned CI red with no code change; a rev-pinned
  `wmp` checkout is the carrier's rule).

## 8. Identity binding — the generic concept, bind primitives

### 8.1 What it is

**Identity binding is the generic concept**: *does this presented
credential describe the same subject as this session (or this other
credential)?* The answer is assembled from **bind primitives** — small,
deterministic, composable checks the flow language names. Pseudonym
comparison is **one** way to do that, not the concept: not every
credential carries a pseudonym (non-PID credentials, EUCCs, SCAs), and
not every session-to-credential binding can use one (the session may
know the subject only under different attributes, from a different
authority).

Mode B has none of this; it is the genuinely new primitive family.
("Identity match" in v0.1; renamed to avoid WMP's `match` flow type, §7.)

### 8.2 The bind vocabulary — one built-in, reference plugins for the rest

**Owner's rule (2026-11-09, v0.3): comparisons are plugin-only except
where they are 100% unequivocal.** Key comparison is the one such case —
two holder keys are the same key or they are not, thumbprint to
thumbprint, with no interpretation, no format rules, and no identity
inference riding on a value. Everything that compares *values* — claim
equality, pseudonym equality, rules — is exact as a *comparison* but
carries a judgment about what the comparison *means as identity
evidence* (the v0.2 review's exact-vs-probabilistic distinction), and
judgments live in reviewed plugin code, not in the engine.

**The one built-in:**

| primitive | semantics |
|---|---|
| `same-key` | both presentations' holder keys (`cnf.jwk`/`DeviceKey`) are the same key (by thumbprint) — 100% unequivocal, hence built-in. **Narrowly applicable**: under the ARF each attestation carries its own key, so two credentials sharing a holder key is the exception (same-batch issuance to one WSCD key, or a deployment that chooses it). Use it when the credentials' rulebooks guarantee it. **Generic key forms (issue #20, 2026-12-10)**: the holder key reaches the binding in any of the campaign's forms — EC (P-256/P-384, RFC 7518 §6.2), OKP (Ed25519/Ed448, RFC 8037 §2) and AKP (ML-DSA, RFC 9964 §6) — each converting to its JOSE member set and thumbprinting over it (`presentation::device_key_jwk`). The COSE `alg` declaration (label 3) is required and cross-checked against the OKP curve or the ML-DSA parameter set the AKP public key's size names; a missing or mismatched declaration refuses. RFC 9864's fully-specified Ed25519/Ed448 identifiers are preferred, with legacy polymorphic EdDSA (-8) accepted explicitly for both OKP curves. Presentation *verification* of the OKP/AKP forms still fails closed at the verifier's alg gate by upstream design (no Ed448/ML-DSA device-signature verify exists yet); the binding itself is form-generic today |

**Reference plugins** (shipped in-repo, reviewed, allowlisted — the
`BindPrimitive` trait of §8.3, exactly what a deployment's own plugin
would be; nothing about them is engine-privileged):

| plugin | semantics |
|---|---|
| `claim-equals` | the claim at context path `a` equals the value at path `b` (or a caller-supplied literal) — exact, format-aware path lookup (mdoc literal-key first, SD-JWT nested), mdoc full-date unwrap. Paths are DCQL path arrays (§5.4). A value comparison; whether it is identity evidence is the flow's statement, visible in the definition |
| `pseudonym-equals` | a pseudonym the **wallet presented** — a claim such as the ADR 002 RP-scoped pseudonym, or a ZK public output such as nym_auth's — equals the value the session knows for this subject under this RP scope. The plugin compares; nothing ever derives (§1). Unequivocal *only if* ADR 002's lifecycle guarantees hold (stability across PID renewal, wallet replacement, recovery); until they do, a mismatch is not proof of different identity — plugin, not built-in, for exactly that reason |
| `rule-match` | a **rule** (claim path → expected value) supplied by the flow's initiating caller, evaluated against one presentation — vc's `IdentityMatch` semantics (Appendix B), the issuer-core §6.5 port generalized to any flow step. On name attributes it is exact as a comparison but probabilistic as identity evidence; a flow that relies on it says so in the definition (§5.1 review note, §14 Q11) |

Two vocabulary rules the implementation pins (P-bw2):

- `same-key`'s sides name the credential ALONE
  (`{step, credential, path: []}`): the holder key is what the
  presentation step recorded (SD-JWT `cnf.jwk` / mdoc `DeviceKey`,
  §5.5), and a claim path on a key ref is a definition error refused
  at load — a key is not a claim.
- Every primitive's parameters validate at definition LOAD
  (`validate_params`), and the primitive name resolves against the
  registry at load — the §8.3 allowlist discipline is a startup
  refusal, not a mid-flow surprise.

Determinism is mandatory (ADR 002's rejection of fuzzy attribute
matching): every primitive and plugin is exact math; **no heuristics
anywhere**, and a primitive that cannot resolve declares mismatch, never
best-effort. The criterion for ever *joining* the built-ins: the
comparison must be 100% unequivocal — same key class as `same-key`, not
same judgment class as a name match.

### 8.3 User-space hooks (the easy bind-primitive path)

Built-ins never close the space: real deployments bind on
attribute-shapes the vocabulary does not know (national identifiers,
organizational ids, derived keys). The flow language therefore has a
**first-class bind-primitive extension point**:

```rust
/// One user-space bind primitive (the easy hook).
trait BindPrimitive {
    /// The name the flow language references (`primitive: <name>`).
    fn name(&self) -> &'static str;
    /// Evaluate: claims of the presentation(s) + the session-known
    /// data → verdict + recorded evidence (never raw values).
    fn bind(&self, inputs: BindInputs<'_>) -> Result<BindVerdict>;
}
```

- **Implementing one is deliberately trivial**: one struct, a name, a
  `bind` over typed inputs (presentation claims by step id, holder
  keys, session data) returning a verdict. No engine internals, no
  lifecycle, no I/O surface — user-space code stays small enough to
  review by inspection.
- Registered by name in deployment config, **allowlisted** per flow
  (a flow referencing an unregistered primitive is a load refusal — the
  plugin-allowlist discipline, §6.7).
- The engine treats a user-space primitive **exactly like a built-in**:
  same evidence recording (verdict + primitive name + parameters, never
  claim values), same refusal codes, same trust placement — a bind
  primitive performs *math*, it never decides trust (§9).

### 8.4 Where the check sits in a flow

```yaml
  - bind:
      id: pid-is-session-user
      primitive: pseudonym-equals          # a REFERENCE PLUGIN (§8.2) — or a user-space name; the engine's only built-in is same-key
      left:    { step: present-pid, credential: pid, path: [pseudonym] }
      against: session.subject.pseudonym   # what the session knows
      scope:   rp                          # the RP scope the wallet derived for
      on_mismatch: fail                    # default; `record` to branch on it
```

The step records `matched: true/false` (plus primitive name and
parameters, never values) in the context; the following steps' `when:`
matchers consume it when `on_mismatch: record`. The default is
fail-closed with a stable code; branching is opt-in and visible (§5.4).

### 8.5 Relationship to the issuer-core §6.5 work

The pre-auth PID-present→bind→issue flow is **flow #1 in miniature** and
lands twice, deliberately:

1. **In issuer-core now** (in progress): config-gated, conformance
   profile untouched — the state machine already enforces
   presentation-before-redemption (a bound session starts
   `awaiting_authorization`; `claim_pre_auth_code` requires `offered`).
   No new states; the challenge machinery is reused. The rule shape is
   `rule-match` (vc's `IdentityMatch` port).
2. **Absorbed by flow-core** at P-bw1: the same flow as a
   `presentation → bind → issuance` pipeline, with the issuer-core gate
   remaining for pure-issuer deployments.

### 8.6 Flow state machine + store

- One state machine per flow *instance* in the core (`engine.rs`). v0.1
  named the states `pending → presenting → matching → issuing →
  issued`, which is flow #1 spelled out and contradicts §5.2 (steps
  interleave; a flow may present, issue, then present again). The
  lifecycle is therefore **generic** and the position in the definition
  is data:
  - lifecycle: `created → running ⇄ waiting → completed | failed |
    expired`, where `waiting` means a response-bearing step has armed a
    handle and the engine is parked on it;
  - position: the **step cursor** (index into the definition, plus the
    `map:` item index when inside one) and a **per-step state**
    (`pending | armed | done | failed`) keyed by step id;
  - illegal transitions refused with stable codes — the `session.rs`
    discipline, new machine.
- `FlowStore` trait: `insert`, `get`, `step` (advance cursor +
  transition, CAS on the record version), `arm/take` per
  response-bearing step (the `ModeBState`/`transaction` CAS
  discipline), `sweep`. In-memory reference + MongoDB production, behind
  `--features mongo` exactly as issuer-core. The record's clear/sealed
  split is §5.5.
- Events: the SSE stream shape (`(unix, state)` transitions + typed
  payload events) for the embedding frontend, plus carrier
  notifications (WMP `wmp.flow.progress` when the target is an
  instance).

## 9. Trust boundary

Unchanged from the family discipline, stated once:

- **go-trust decides, fail-closed.** Every *acceptability* question —
  may this flow run for this caller, may this presented credential be
  trusted, may this issuance proceed — is an AuthZEN query
  (`IssuanceTrustQuery`, `TrustQuery`, `WalletProviderTrustQuery` — the
  three existing decisions; flows may add evidence fields, not new
  decision bypasses).
- **The evidence names the definition.** Every flow-level query carries
  `flow_id`, `language_version` and the definition's content digest
  (§5.4), so a deployment can permit only reviewed definitions — the
  pin the circuit catalog gives circuits. This is also the answer to
  §14 Q3: PDP calls sit at the engine boundary, and a flow that wants a
  visible policy gate expresses it as `when:` over recorded evidence.
- **Bindings are not trust.** `same-key`/`pseudonym-equals` are math;
  the PDP never sees them, and they never substitute for a trust
  decision. A deployment wanting *policy over bindings* (e.g. "accept
  `pseudonym-equals` only for MS X") expresses it as PDP rules over the
  binding *result* recorded in the evidence.

---

## 10. Security and PII properties

Carried up from issuer-core, unchanged in spirit:

1. **Subject data is sealed at rest** (vault), including `rule-match`
   rule values and presentation claims — the clear/sealed record split
   of §5.5. The plaintext context exists in memory for one step, is
   never logged and never leaves the process.
2. **PII never transits error paths or logs** — refusals name paths and
   codes, never values.
3. **No standing subject index** — flow records key on handles, not
   subjects; the operator retains the flow↔subject mapping.
4. **Remote URLs are hostile I/O targets** — `fetch` providers enforce
   scheme/host policy, redirect caps, streaming budgets before
   allocation (verifier-core ts11 discipline).
5. **Stable machine-readable refusal codes** for every engine and
   primitive refusal.
6. **Signing through the Signer interface** — issuance inside flows uses
   issuer-core's signer (HSM-capable); flow-core adds no signing of its own.
7. **Audit events carry identifiers only** (issue #31): the optional
   `[audit]` section enables one process-wide RFC 8417 SET emitter over
   the request-object signer. The driver emits
   `urn:siros:audit:flow:transitioned` after persisted lifecycle and
   fetch outcomes with the flow id, from/to states, and outcome token —
   never claim values, provider payloads, or token material. Delivery
   errors propagate; `fail_closed` selects whether the audited operation
   refuses. Completion is contingent on the final audit regardless of
   `fail_closed`: a durable `finalizing` marker keeps the record non-terminal
   until that delivery confirms; on failure the record is `failed` and the
   sealed context is purged. Startup refuses an incomplete existing file
   tail and validates the sidecar lock at startup. Issuer strings reject JSONL
   quotes, backslashes, and control characters. File events wait for
   successful boundary capture before signing or writing. File emission and
   recovery hold `<destination>.lock` exclusively, releasing it between
   failed attempts so a rotator can repair the destination; external rotators
   MUST hold the same sidecar lock around rename or copytruncate. Under that
   coordination, recovery recreates a missing destination and removes only
   the current incomplete tail, with no rename over an independently rotated
   destination and no scan/truncate
   extension race. A complete unconfirmed line may
   repeat the identical JWS, which consumers deduplicate by `jti`. A partial
   write therefore cannot become an invalid appended record. Invalid
   destinations refuse startup, and `https://` is refused as unimplemented
   rather than silently falling back.

---

## 11. Testing strategy

- **Fixture-backed flow definitions** (the goFF model): every shipped
  flow in `flows/` runs in CI against mock-core fixtures (recorded
  presentation responses, PDP doubles, plugin stubs) — a definition
  change is a visible diff against recorded output.
- **Core-level oracles**: presentation steps round-trip through
  verifier-core with real credentials (the wallet-core conformance
  fixtures); issuance rounds into verifier-core verification (the
  issuer-core P1 discipline).
- **Language tests**: every construct positive+negative, unknown-kind
  refusals, non-Turing-completeness guards (a definition with a
  computed `map` source is refused).
- **Definition identity tests**: digest stability across YAML
  re-serialization and JSON emission, `language_version` refusal, and
  the PDP evidence carrying the digest (§5.4, §9).
- **Conformance**: where WE BUILD publishes test-bed specs (the ITB),
  flow fixtures target them; the interop test bed is the external
  oracle.

---

## 12. Alternatives considered

- **Extend SUNET/vc's apigw instead** — vc's 48.6k LOC lives mostly in
  auth-provider plugins and the session machinery; adding a general flow
  language there couples business logic to a Go codebase we are
  replacing, and its plugin shape (Go interfaces) does not give the
  config/code boundary the ZK layer's exit criterion demands.
- **Temporal/Camunda/etc.** — general engines are Turing-complete by
  design, carry their own state stores and PII surfaces, and make the
  "subject data never transits the engine in plaintext" property
  unprovable. Rejected.
- **Compose via the existing HTTP surfaces (issuer-core +
  verifier-core as services)** — viable deployment mode, kept as a
  config option (§4.3), but in-process is the reference: fewer hops for
  sealed data, single trust boundary.

### 12.1 The embedded signing posture (issue #17's re-pin, added 2026-12-09)

The embedded issuer's signing material loads as ONE hot-reloadable set
(`signing: Arc<HotSigning>` — issue #17), swapped atomically on
SIGHUP with the previous generation retained on a refused reload.
The **boot/reload parity rule**: the embedded `[signing]` config is
JWK-JSON only — upstream reloads re-read with `serde_json::from_str`,
so a PEM `jwk_path` that parses at boot (flow-core's own loader)
would refuse *every* reload. PEM, `pkcs11`, `metadata_*` and
`request_encryption_jwk_path` are therefore **rejected at startup**
with a message naming the constraint: a deployment wanting those
members restarts (they rotate there), and the boot's parse + signing
gate (`keys::validate_signing_alg` — issue #18) is exactly the
reload's. Since issuer-core v0.12.0 (issue #78, closed) the gate is
the key's own **ES256 or ES384** — the signer trait is
algorithm-generic, every signing surface (the verifier role's request
objects, the embedded issuer's credentials, the integrator
assertions, the mdoc device keys) derives the algorithm from the
key's curve, and everything beyond that vocabulary (P-521, OKP, RSA)
still refuses at load. The status-client's assertion signer
(`snapshot_signer::AssertionSnapshotSigner`) pins one snapshot per
assertion window — `public_jwk()` holds the generation, the signing
call consumes it — so a SIGHUP between the assertion's halves
cannot mix generations. Across *concurrent* assertions the window is
one-generation-wide rather than zero (closing it fully needs an
upstream hook; [siros-issuer-core
#78](https://github.com/sirosfoundation/siros-issuer-core/issues/78)
is the natural place); flow deployments run one status client per
process on a path that allocates a handful of tokens per minute, so
the residual window is theoretical there. Recorded here rather than
fixed in a comment, per the family's doc rule.

---

## 13. Phasing (proposal)

| Phase | Scope | Exit criterion |
|---|---|---|
| **P-bw1** | Language + engine + FlowStore + **carrier abstraction with the deep-link carrier** + `presentation`/`bind` (`same-key` built-in + the `rule-match`/`claim-equals` reference plugins)/`issuance`/`store`; the pre-auth PID→bind→issue flow in the language, parity-tested against the issuer-core §6.5 implementation | that flow definition-only; engine unchanged by a second flow's *data*; definition digest in PDP evidence |
| **P-bw2** | Multi-query presentations (one transaction, several credential queries; the verifier-core `credential_sets` dependency, §6.1); `same-key` built-in + the `claim-equals`/`pseudonym-equals`/`rule-match` reference plugins (§8.2); §2.1 flow 1 (company-bound SCA) end-to-end with the names-comparison plugin, labelled probabilistic (§14 Q11 resolved); DC API carrier | §2.1 flow 1 in `flows/`, fixture-backed, with its binding stated honestly |
| **P-bw3** | `token` (JWT) + `fetch` plugins; §2.1 flow 4 as integrator-asserted identity + PID presentation | plugin allowlist enforcement tested; declared `fetch` inputs checked at load |
| **P-bw4** | WMP carrier (`wmp.flow.*` adapter, instance selectors, `oid4vp`/`oid4vci` flow types); §2.1 flows 2–3 | wallet instance round-trip over WMP — against `siros-wallet-headless` as the instance it orchestrates (§7, Q10 resolved) |

**Evidence (the exit criteria, as landed):**

- **The vocabulary closure (2026-11-10, post-P-bw3):** `notify` landed
  (§6.6 — the last v1 step kind): the typed event + the SSE stream,
  kinds and authored text only (§10); the shipped ehic flow notifies
  `credential-issued`, and the ehic e2e reads the event from the
  status AND from the live stream. **Flow 4 ships in `flows/`**
  (token-sourced-attestation): the plugin contract is the NAME `idp` —
  gdc wires it to the mini-oidc via JWKS DISCOVERY (its key is
  ephemeral per boot — a static pin can never be honest; the reference
  plugin's discovery source fetches + caches, selects by kid, and
  picks up rotation — tested), the local overlay wires the compose
  mini-oidc, and the app-build load gate is tested for the whole
  shipped set (plugins.rs). **The recorded digests** (§11's goFF
  model, landed): tests/fixtures/recorded-flow-digests.json — every
  shipped flow's digest is asserted; a definition change is a visible
  diff against that file (regenerate deliberately with the
  gen-digests example).

- **P-bw1 (2026-11-09/10):** the pre-auth PID→bind→issue flow
  definition-only; five shipped definitions, all digest-stable; the
  engine unchanged by a second flow's data; the definition digest in
  every instance record. **LIVE on gdc:** the round-trip test
  (`siros-flow-service/tests/live_gdc.rs`, `--ignored`) runs the
  whole chain against the deployed
  `https://sirosid-gdc-flow-core.fly.dev` with gdc's REAL go-trust
  deciding every hop: start → a PID issued by the deployment's own
  embedded issuer (x5c-chained, entity-keyed PDP permit) → presented
  back → EHIC issued, redeemed and verified. The live run forced
  three issuer-core fixes (SD-JWT VC discovery at
  `/.well-known/jwt-vc-issuer`; the integrator's AuthZEN subject is
  the ENTITY not the key fingerprint; the signing chain (x5c) in
  issued SD-JWTs) — the local PDP doubles could never have caught
  them.
- **P-bw2 (2026-11-10):** the bind vocabulary closed —
  `pseudonym-equals` implemented (compare-only, load-time parameter
  validation); `same-key` compares the recorded holder keys through
  the real primitive (credential-addressed refs; the v0.1 test
  harness that computed its own answer is gone); the allowlist and
  parameter validation enforce at definition LOAD. §2.1 flow 1
  (`company-sca`) end-to-end: one transaction, two credential
  queries, the names-comparison binds labelled probabilistic, the
  merged-subject SCA, the wrong attorney refused fail-closed
  (`company_sca_e2e.rs`). **The DC API carrier** (the row's
  remainder, 2026-11-10): a presentation step names `carrier: dc_api`
  (or the deployment default, `service.default_carrier`); verifier-
  core's `create_dc_api_request` arms it — `response_mode
  dc_api.jwt`, the holder-binding audience the calling page's ORIGIN
  (the DC API handover). The reply envelope marks the carrier so a
  front-end plays the right hand (`credentials.get` vs a URI); the
  response path is OID4VP's own (the DigitalCredential's `data`
  POSTs to the `response_uri`). Proven both ways
  (`dc_api_carrier_e2e.rs`): the origin-bound presentation completes
  the walk; the redirect flow's audience (`client_id`) is refused —
  a DC API response cannot be replayed into a redirect context and
  vice versa. **P-bw2 is closed.**
- **The wallet drill (2026-11-10):** the real wallet-frontend drove a
  started flow against the deployed gdc (sirosid-tests
  specs/flow/flow-core-drill.spec.ts — the standing spec, runnable
  against any deployment with FRONTEND_URL/ADMIN_URL/ADMIN_TOKEN/
  VC_APIGW_URL/FLOW_CORE_URL). Proven with the real wallet: the
  request-by-reference surface (the deep link → /cb → the request
  object fetched cross-origin → the DCQL matched → the honest
  preview → the Share sign), the wallet-side auth (a CDP virtual
  authenticator as the WSCD), and the registry PID redeemed from
  the vc-apigw through the authorization-code leg into the wallet.
  Surfaced and fixed on flow-core's side: the request-object
  endpoint (§6.1 — a real wallet fetches the JAR from a URL; the
  reply-by-value alone is a custom driver's shape), the
  wallet-facing CORS, the ONE route table (the merged surface 404'd
  what the standalone served), and — with verifier-core 443b2af —
  the OID4VP request's client_metadata must carry
  `authorization_encrypted_response_alg/_enc` or wallets refuse to
  encrypt and their engine rejects the answer. Surfaced and NOT
  fixed here (the wallet stack's own line): the deployed gdc wallet
  pair cannot complete a `direct_post.jwt` presentation — the
  engine (integration 12) expects the client to return
  `response_jwe`, the frontend signs plainly, and gdc.yaml documents
  exactly this "BREAKING for clients … until the SDKs land" state.
  The precise blockers, identified by the drill: no backend
  redeploy closes it — the engine (main 1cc28310 and gdc's
  integration 12 alike) sends response_encryption in the sign
  request and REQUIRES the client to return response_jwe ("the
  engine never holds the vp_token", oid4vp.go:2053) — while every
  RELEASED frontend's signPresentation returns { vpToken } alone
  (no JWE path). The closing piece is the wallet-frontend's
  client-held response encryption — UNMERGED
  (feat/client-held-response-encryption @ edcacb9dd; no tag
  contains it, 0.6.0 does not) — plus the backend's client-auth
  WIP line. Re-pin gdc's frontend when the branch lands; the drill
  spec is the standing re-run.
  The drill therefore stops one hop short of the PDP permit — the
  hop is the wallet pair's, not flow-core's, and the scripted live
  round trip (live_gdc.rs) already proves the PDP permit path with
  the same trust shape. **RESOLVED (owner-approved, the plain
  mode):** the per-step plain direct_post opt-in (below) plus the
  shipped ehic-pid-presentation-plain twin gave the drill a vehicle
  the CURRENT pair completes — the drill is GREEN end-to-end: the
  real wallet's Share → the engine's clear-form POST → the live PDP
  PERMIT → the EHIC → the completed flow. The .jwt twin became the
  drill's vehicle the next day (2026-11-11): gdc's frontend re-pinned
  to the client-held-response-encryption branch build
  (sirosid-rc-encryption.1, published through the wallet-frontend
  repo's own workflow), and the .jwt drill ran GREEN end-to-end — the
  frontend encrypts (response_jwe), the engine relays, the live PDP
  permits, the EHIC completes. BOTH response modes are now
  drill-proven with the real wallet.
- **The plain direct_post mode (2026-11-10, owner-approved):**
  OID4VP's unencrypted response mode, as a per-step opt-in with the
  encrypted mode the default — verifier-core's
  wallet-drill/plain-direct-post branch (dfe710e8): the plain request
  carries no JARM parameters (a wallet must not be invited to
  encrypt), the mdoc transcript keeps the family's shared 4-item
  handover (the .jwt suffix governs only the response's encryption),
  and process_response_plain takes the clear form with every
  encrypted-mode check — the modes never cross (tested both ways).
  The shipped ehic-pid-presentation-plain twin drives the drill
  end-to-end against the CURRENT gdc wallet pair: the real wallet's
  Share → the engine's plain POST → the live PDP permit → the EHIC.
  Surfaces the drill's odd find on the way: issuer-core serializes
  the pre-authorized grant member hyphenated (OID4VCI ID1 §4.1.1,
  like the grant URN's tail) — every test that indexes the offer
  must use `pre-authorized_code`, never the snake_case spelling.
- **P-bw3 (2026-11-10):** the `token` and `fetch` step kinds over the
  plugin surface (§6.7), with the reference `id-token` plugin (the
  issuer-core `verify_bearer_assertion` checks generalized:
  signature/`iss`/`aud`/freshness, each refusal tested) and the
  reference `http-json` provider (bounded, fail-closed, its input
  surface from config). The exit criteria, tested: **the allowlist
  enforcement is a load refusal** (`plugin_unknown`; the service runs
  the same gate for every definition at startup) and **the fetch
  input-surface audit refuses at load** — a definition routing
  undeclared subject data to a provider never runs. Derived values
  are reachable by refs (§5.5's addressing closes: outputs key by
  step id; refs name them `{step, path}`). §2.1 flow 4
  (token-sourced attestation: integrator-asserted identity + PID
  presentation) end-to-end: the token's claims feed the bind
  (claim-equals on names, labelled probabilistic, its left side a
  derived ref) and the merged subject (employee_id/department from
  the token; the PID's identity); the wrong asserted person refuses
  at the comparison; the fetch variant proves the
  declared-inputs discipline end-to-end (`token_fetch_e2e.rs`,
  `plugins.rs`). Flow 4's definition ships in `flows/` when a
  deployment wires its asserting party's plugin — the shipped set
  stays deployable without plugin config.

## 14. Open questions (the iteration list)

1. **RESOLVED (2026-11-08, §5.3): the language.** YAML definitions,
   TOML deployment config, schema = JSON tree.
2. **RESOLVED (owner, 2026-11-09, §8.2): comparisons are plugin-only
   except where 100% unequivocal.** `same-key` is the one built-in;
   `claim-equals`, `pseudonym-equals`, and `rule-match` are **reference
   plugins** — reviewed, allowlisted code on the same `BindPrimitive`
   trait a deployment's own plugin would use, nothing engine-privileged.
   The criterion for joining the built-ins is structural: same key
   class as `same-key`, never the judgment class of a value comparison.
   RESOLVED (P-bw1/P-bw2, implemented): the surface is
   `BindPrimitive { name, validate_params, bind(context, params) }` —
   the context (§5.5) supplies the presentation results, holder keys
   and flow inputs; `validate_params` runs at definition load. The
   session-side value reaches `pseudonym-equals` as a context ref to
   a flow INPUT (`expected`); the presented side is a ref to the
   presented claim (a nym_auth public output arrives as one). The
   wallet derives, the plugin only compares (§1) — the derivation
   inputs never reach the engine.
3. **RESOLVED (2026-11-09, §5.4, §9): PDP placement.** Engine-boundary
   calls, with the definition digest in the evidence; flows express
   policy gates as `when:` over recorded evidence, not as a `pdp:` step.
4. **WMP profile and instance selectors** for P-bw4 — reframed by §7:
   the question splits by relationship (`wmp` profile on (a); `wmp` or
   `scc` on (b); none on (c)). The selector grammar sits on the
   backend's instance registry and is a PDP-governed authorisation
   surface. Needs a pass over the current WMP spec draft and the
   profiles proposal (`wmp/analysis/wmp-protocol-profiles-proposal.md`).
5. **RESOLVED (owner, 2026-11-09): the repo is `siros-flow-core`.**
   `bw` tied a generic flow engine to the Commission's *EU Business
   Wallet*, a term with regulatory load the component does not carry;
   "business wallet" is one deployment of it. The document and component
   are renamed throughout (v0.3).
6. **issuance in-process vs sidecar** — confirm §4.3 recommendation as
   the reference path.
7. **RESOLVED (2026-11-09, §5.4): definition versioning.** Semver the
   language, `language_version` per definition, refuse unknown versions
   at load, content digest as the definition's identity.
8. **Where flows live.** Shipped in-repo (`flows/`, reviewed) vs loaded
   from deployment config (admin action)? Lean: both — in-repo flows are
   tested fixtures *and* installable; deployment-config flows require the
   same validation pass.
9. **RESOLVED (2026-11-09, §5.4): `as` and `fork:` are not v1
   constructs.** Step ids are the names. Re-open when a flow needs an
   isolated sub-pipeline.
10. **RESOLVED (owner, 2026-11-09, §7): the holder role.** Holding
    belongs in `siros-wallet-core`; flow-core delegates and is a WMP
    peer. The line: `siros-wallet-core` grows the PKCS#11-backed
    headless holder (non-PID-bound credentials: EBW-OID and similar);
    the new `siros-wallet-headless` repo (Rust native) embeds it and
    provides the WMP-facing headless holder component; `siros-wscd-manager`
    grows the PKCS#11 plugin for direct HSM-based binding (the headless
    server path — distinct from R2PS's human-presence path); one shared
    `wmp-core` crate on both sides; `go-siros-cli` archived.
11. **RESOLVED (owner, 2026-11-09, §5.1 note): flow #1's binding.** The
    WE BUILD PoA identifies its attorney by `attorney_full_name` only.
    Decision 2's plugin-only rule makes (b) the *general mechanism*, not
    a concession: a **`rule-match`-on-names reference plugin, labelled
    as probabilistic identity evidence**, is how flow #1 runs against
    today's PoA. (a) — asking the PoA rulebook for the representative's
    PID `id` or RP-scoped pseudonym — remains the ADR-002-aligned ask,
    tracked as a **rulebook change**, not an engine blocker; when the
    rulebook carries it, `pseudonym-equals` replaces the names plugin in
    the flow definition and the engine does not change. No longer blocks
    P-bw2.

12. **NEW (owner, 2026-11-09) — migrating the hard-coded presentation
    flows out of issuer-core.** issuer-core carries two hard-coded
    single-presentation flows: Mode B (§7.3: present PID → verified
    claims become the session subject → mint the code) and the §6.5
    pre-auth binding. flow-core now ships their shapes as definitions
    (`ehic-pid-presentation`, `preauth-pid-issue`). Lean: **yes,
    migrate** — once flow-core fronts them, the issuer-core paths
    retire behind their existing config gates, one deployment at a
    time; the OIDF conformance profile drives Mode B through
    issuer-core's own surface today, so retirement must not move that
    gate (the suite stays green on issuer-core regardless). Open: the
    retirement phase (post-P-bw2, when a flow-core deployment has
    absorbed the parity flows) and whether issuer-core keeps a
    minimal built-in presentation path for small deployments that will
    never run flow-core.

## Appendix A — the four flows, first-cut in the language

To be developed as the P-bw1/P-bw2 fixtures; kept here as the
vocabulary's acceptance test. Flow #1 draft appears in §5.1 — and
already fails the test as v0.1 drafted it (§14 Q11), which is what an
acceptance test is for. The remaining three should be drafted **before
P-bw1**, not after: they are the evidence that the §6 vocabulary closes
over §2.1, and flow 3 (payment receipt: a business instance *presents*
PoA + SCA) is the one most likely to expose the missing holder role
(§7).

## Appendix B — vc reference inventory (ported semantics)

- `pkg/openid4vci/identity_match.go` — `IdentityMatch`/`ClaimTest`/
  `Validate`/`ClaimPaths` → the `rule-match` bind primitive (§8.2).
- `internal/apigw/apiv1/identity_match.go` — `matchPresentedIdentity`,
  mdoc full-date unwrap → the binding's evaluation.
- `internal/apigw/apiv1/handlers_verifier_presentation.go` —
  `lookupClaimPath` (format-aware path resolution), `claimValueMatches`
  → generalized into `claim-equals` and the identity-match evaluator.