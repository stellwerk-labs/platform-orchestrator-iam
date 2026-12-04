# Decisions

- Upgrade qualification may supply a verified isolated current-image context;
  ordinary use retains its repository default. Legacy released source remains
  a separate exact historical baseline. Fixture services use immutable digests.

- Preserve the complete pinned Distroless base and BuildKit SBOM/provenance.
- Reproducibility compares actual platform payload manifests/configurations/layers/binaries/notices. Attestation and full index variance is recorded, not suppressed.
- Collect production notice graphs separately for each Linux architecture and all shipped executables. Restrict SDK classifier exceptions to exact declared module identities and verified legal bytes/source provenance.
- The application's classifier prefix may cover only its own root module and exact shared SDK from the same source checkout. Other similarly prefixed module identities fail; the own SDK receives the actual source root LICENSE explicitly.
- The sole binary false-positive policy is bound to an exact reviewed finding, adjacent source literal hashes, ELF architecture, dependency version/checksum, no replacement and Go toolchain metadata. Ordinary-file scanning has no such exception, and artifact-owned ignore controls are rejected.

## Installation settings and Provider retirement

- Session policy changes serialize with user authentication and renewal; persist explicit human settings grants, revision checks and audit records. Environment durations seed policy once, while saved installation policy survives restart.


## 2026-11-12: IAM database TLS

- Preserve existing permissions, confirmation and default behavior. PostgreSQL TLS is opt-in through `DATABASE_SSLMODE`; use existing driver and certificate mechanisms.
- Catalogue filters use complete optional summaries, omit version data for core-only readers, and keep unavailable distinct from false. Verification remains unimplemented; its filter is intentionally present with an explicit limitation.

## 2026-11-13: Plaintext deployment log privilege

`deployment_logs_read` requires an exact configurable-role grant or `manage_all`; ordinary `deployment_read`, Viewer (`read_all`), Deployer (`write_all`), and generic level grants do not grant plaintext logs. Canonical Admin receives access through existing `manage_all`. Organization, project, and environment assignments follow existing resource-tree inheritance, so administrators can delegate narrowly through existing role and membership management. No stored-role or schema migration is needed because core permission definitions ship in code. Deploy IAM with the new catalog before CP begins checking the permission.


## 2026-11-13: Public IAM 2.8.0 dependency closure

Pin IAM shared v1.4.0 as a real published dependency before public PR qualification. Preserve the reviewed TLS and managed-log source commits, use Go 1.26.11 and the existing CI/release mechanisms, and document the access change and IAM-first rollout. Hosted required CI remains mandatory before merge and stable publication.


## 2026-11-13: Signed source successor

Preserve unsigned 2.8.0 tag and empty draft after cancelled run43507431186. Recover forward as 2.8.1 from actual main3e033, with protected GitHub SQUASH landing and exact-source signature verification. No workflow, behavior, dependency or signature gate change.

## Native pipeline source export

Prepare Native pipeline application changes as a source export with all product code, tests, documentation and release controls retained.

## 2026-11-25: Pipeline RC documentation

Mark Deployment Pipelines as an RC feature, separate from the current stable release.
Preserve direct Apply as the built-in default; publishing a recipe alone changes no default.
This documentation correction changes no runtime, schema, dependency or RC version
and does not invalidate the existing functional qualification.

## 2026-12-02: Deployment admission principal from a token file

Context: Core admits Deployments only from the Data Plane's admission identity
(CP `DEPLOYMENT_ADMISSION_IDENTITY`), a static-token platform principal that
until now only `POST /platform-principals` could create after IAM runs. A Helm
chart cannot do that declaratively, and an API token expires (1 to 3660 days),
which stops every Deployment. The chart will generate one random token into a
Secret, mount it into IAM and the Data Plane, and configure Core with a UUID
that IAM publishes.

- Setting `DEPLOYMENT_ADMISSION_TOKEN_FILE`, optional. Unset: IAM reads nothing,
  writes nothing and the API behaves as before. Set: at start, before serving,
  `main` calls `api.ProvisionDeploymentAdmissionPrincipal`, which ensures the
  platform principal `00000000-0000-7200-8000-000000000001`
  (`model.DeploymentAdmissionPrincipalID`, display name `Deployment
  admission`) exists as a static-token platform principal whose only token is
  the file's, and then sets the server's `DeploymentAdmissionProvisioned`
  boolean for the 409 guard. Provisioning is bounded to 30 s, so a held lock
  ends start-up with an error naming the wait. Any failure stops IAM, and
  with it every login.
- The UUID is a service user ID (sub-variant 2, `userid.IsServiceUser`, which
  Core's `ServiceIdentity` requires) with a zero UUIDv7 timestamp, so
  `NewServiceUserTokenId`, which every API create uses, never generates it.
  It is published in `docs/plugin-workload-identity.md`. Not in the shared SDK:
  the root module pins a published SDK version, Core takes the UUID from
  configuration, and the chart needs only the literal.
- Token: the exact bearer string the Data Plane sends. IAM trims surrounding
  whitespace with `strings.TrimSpace`, as the Data Plane's
  `LoadServiceBearerToken` does, so both sides agree on the bytes. The rest
  must be what the gateway check (`InternalAuthenticate`/`classifyToken`)
  accepts as a service user token: `SU-` followed by canonical padded base64url
  (re-encoding the decoded bytes reproduces it; this rejects interior
  whitespace, line breaks Go's decoder would skip and non-zero trailing bits).
  It must encode at least 33 bytes, the length of API-issued tokens
  (`ServiceUserTokenEntropyBytes`); IAM cannot check randomness, so the docs
  require a cryptographically secure source. IAM reads at most 16 KiB, the
  Data Plane's bound for the same file. Empty, short or malformed input stops IAM
  with an error naming the setting and the rule, never the token. So does a
  token another service user already holds (the likely mistake: copying the
  Data Plane's earlier API-issued token): `current_token_sha256_hash` is not
  unique and the gateway's lookup would pick either principal. The chart
  must therefore generate `SU-` plus random base64url, for example
  `printf "SU-%s" (randAlphaNum 64)` (48 bytes); a bare `randAlphaNum 64` is
  classified as a session token and refused. The hash is computed through
  `classifyToken`, the gateway's own function, and stored like an API token
  (SHA-256 of the decoded bytes); the token itself is never stored or logged.
- Expiry: none in effect. The stored expiry is 9999-01-01T00:00:00Z: in the
  last year RFC 3339 (and Go's JSON encoding) represents, with headroom so a
  time zone conversion east of UTC cannot push it into year 10000, which
  would fail JSON encoding in IAM or Core. The schema check and
  `HoldsStaticToken` tie a static token to a non-null expiry, and Core reads
  `credential: static_token`, so a real NULL would need a migration and break
  Core's check. An expiring admission token is exactly the outage this change
  removes; the token's lifetime is the Secret's, like `SUPER_USER_TOKEN`.
  API-issued tokens keep their expiry rules.
- Rotation: IAM reads the file once at start. Change the Secret, then restart
  IAM and the Data Plane together (a `subPath` mount never refreshes, so the
  Data Plane's per-request re-read sees the old bytes until it restarts). A
  restarted replica replaces the hash; the old token stops on every replica
  within the authentication cache TTL (60 s), like an API regenerate.
  Admission fails between the IAM replacement and the Data Plane restart, so
  the chart rolls both on a Secret checksum. No file watching: it would add a
  loop, partial-write reads and replica disagreement for no gain under
  `subPath`.
- Adoption: an existing static-token platform principal with the UUID is
  adopted (token, expiry, display name and generation replaced). The API can
  never create that UUID, so such a row is either an earlier provisioning or
  one an administrator regenerated while the setting was unset; such a
  principal holds no organization, role or binding, so its authority is only
  what Core grants the reserved UUID by configuration (the admission identity,
  or a plugin installation's `admission_checker_id` if an operator records
  it there).
  An organization service user or a workload principal with the UUID stops
  IAM instead: adopting would hand its roles or binding to the file's holder.
- API while the setting is set: regenerate and delete of the provisioned
  principal answer 409 after the permission check (the spec gains a 409 for
  delete); the file stays the only source of its token. Create cannot reach
  the UUID, and binding is already refused for a static-token principal.
  Unset, the principal is an ordinary static-token principal again:
  unsetting does not revoke the token, so delete it through the API to retire
  it.
- Minimum privilege: no organization, no role (the schema forbids roles for
  platform principals), no binding, no platform permission: naming the UUID
  in any platform permission list stops IAM at configuration load. The Data
  Plane's `bootstrap-admission.py` grants nothing either; Core authorizes
  admission by identity alone. The UUID lives in `internal/model`, beside the
  platform principal type, so `internal/config` can use it without an import
  cycle. Not in `shared/userid`: the root module pins a published `shared`
  version, so a new constant there compiles only after `shared` is pushed,
  tagged and re-pinned, and Core (pinned to `shared` v1.4.0) reads the UUID
  from its configuration anyway.
- Replicas: one transaction: the duplicate-token check, `INSERT ... ON CONFLICT
  (id) DO NOTHING`, an `UPDATE` only when the hash or expiry differ, then a
  kind check, at READ COMMITTED set explicitly. Row locks and READ COMMITTED
  re-evaluation let concurrent starts converge: one replica creates or
  replaces, the others find the row current. Inheriting a REPEATABLE READ
  database default instead fails with `could not serialize access due to
  concurrent update` (40001), shown with the concurrency test. Replicas reading
  different files (a half-rolled rotation) end with the last writer; the
  chart's rollout makes them agree.
- Audit: provisioning records like an API change: the log messages `created
  static-token platform principal` and `regenerated platform principal token`
  with `platform_principal_id`, `operator` = IAM's internal system identity and
  `source` = `DEPLOYMENT_ADMISSION_TOKEN_FILE`, and the row's `generated_by`
  and `generated_at`. An unchanged start logs that the principal is current.
- Review outcomes (fresh design review): adopted the duplicate-token refusal
  and the expiry headroom above. Not adopted: answering 409 for regenerate of
  the reserved UUID even when the setting is unset (it would change API
  behaviour without the setting, and the replica-rollout window it targets
  stays open for delete anyway; both are deliberate privileged calls and the
  next IAM restart restores the file's token); a single `ON CONFLICT DO UPDATE
  ... RETURNING (xmax = 0)` upsert (less readable; a concurrent delete is
  already refused while the setting is set, and the rare exit restarts into a
  converged state); a workload-binding check on adoption (reachable only
  through direct database writes). Refusing the reserved UUID in
  `PLUGIN_WORKLOAD_BINDING_WRITERS` and the file size bound were deferred
  here and adopted after the security review below.
- Clean-code review outcomes (fresh review at green): one token rule and one
  error message instead of three branches, since the canonical re-encode
  already implies the prefix and a non-empty token; leak check per error
  input; a test that the 409 comes after the permission check; removed
  assertions that no mutation of this change can fail. Kept the wrong-token
  test the reviewer called redundant: the brief requires it, and it alone
  catches a hash computed over part of the token (shared by provisioning and
  the gateway through `classifyToken`).
- Security review outcomes (independent review of `f51e760..93aedf3`, no
  confirmed vulnerability): adopted the permission-list refusal, explicit
  READ COMMITTED, the 16 KiB bound, the 30 s start-up bound, provisioning as
  a function `main` calls with a server boolean for the guard, the corrected
  provisioning docstring (no binding check), and the documentation of length
  versus randomness, the token's sensitivity, the login outage on a
  provisioning failure, a Secret changed without restarts, and the
  per-replica guard. The unit test of "unset creates nothing" became a test
  of the retire path: whether provisioning runs is now `main`'s decision, and
  CI's compose suite starts IAM without the setting.

- Candidate publication recognizes a free destination or an unchanged empty draft already reserved by this exact authenticated workflow run. Everything else holds for reconciliation. The release ID comes from the authenticated REST create response. The verified Fulcio invocation binds the receipt to an attempt, and every prior attempt must explicitly have skipped OCI copy.

## 2026-12-04: Console cost settings qualification

- Route the cost settings endpoint through the existing optional IAM browser fixture to the real Data Plane peer. The fixture continues to authenticate each local request, and the peer uses disposable Vault Transit for credential storage.


## 2026-12-04: Service-user role inputs

- Document the existing distinction between omitted roles, explicitly empty roles and an explicit assignment list.
