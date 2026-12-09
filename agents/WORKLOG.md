# Worklog

## Complete raw tar metadata coverage

- Retain every raw layer header, PAX extension, padding and trailing byte in a
  separate metadata stream, excluding only regular bodies already retained and
  inspected separately. Validate monotonic body offsets and exact body sizes.
  Keep the existing binary-only policy bound to per-file executable evidence.
- Real OCI fixtures with seeded credentials in arbitrary PAX metadata and after
  tar EOF both reproduced the gap before the correction. Mandatory strict scans
  reject both afterward without printing their values. Whiteout coverage remains.

## Immutable BuildKit SBOM generator

- Pinned BuildKit's existing SBOM generator to
  docker/buildkit-syft-scanner@sha256:ae4f3b554449e7e25548e7d8ccc029d17357348e30c6e3df01b92bc93654d6a9
  in both candidate/stable builds and any existing dependency-seed pair.
  Official registry descriptors verify the index and Linux amd64/arm64 manifests.
- Preserve maximum provenance and all SBOM attestations. This existing generator
  is distinct from the unchanged external Syft 1.54.1 image used after inspection.
  Workflow contracts require the exact generator pin and reject mutable sbom:true.
  No build, push, or publication was executed for this tooling correction.

## Upgrade fixture and isolated current build context

- Pinned the existing SpiceDB v1.45.4 upgrade fixture to its coordinator-verified
  official manifest index. Added CURRENT_BUILD_CONTEXT for the current IAM image;
  its default remains the normal repository entry point. Private qualification
  verifies its sealed disposable context immediately before invoking this path.
- The legacy IAM image remains an exact git-archive released-ref baseline, not a
  claim that old artifacts implement current notice or reproducibility policy.
- Three contract tests execute the actual POSIX context-selection expression,
  check exact current/legacy build wiring and image pin, and validate shell syntax.
  No Docker build, upgrade suite, push, or publication ran for this correction.

## Exact ORAS installer version validation

- Corrected shell ERE escaping in the Linux ORAS1.3.4 installer. The regression executes the actual installer expression with valid and invalid version output, rejecting wildcard dots and version suffixes without changing approved tool/version/archive checksums.

## Server artifact foundation

- Added pinned image bases, deterministic Go build settings, architecture-specific /licenses collection, exact SDK source-license provenance, and safe OCI payload inspection/scanning.
- Added helper fixture tests with mandatory pinned go-licenses and gitleaks, including both architectures, changed/missing legal content, binary secrets and whiteouts.
- Fixture/static evidence only. Production builds, hosted suites, public SDK resolution, independent full-image reproducibility and cryptographic attestation verification remain separate required evidence.
- See DECISIONS.md and LEARNINGS.md for the scope and tool limitations.

## Prepublication artifact wiring

- Candidate, stable and existing dependency-seed publishers now build complete local OCI layouts, preserve BuildKit SPDX/provenance, rebuild without instruction cache, inspect/scan both payload sets, compare actual platform bytes and generate pinned offline Syft SPDX before publication.
- ORAS copies the exact inspected layout with unchanged attestation/index bytes. BuildKit itself is digest-pinned; source epoch and gzip/media settings are explicit. Evidence distinguishes platform equality from envelope/index variance.
- Existing human-review environments, repository/event guards, strict suites and duplicate-destination checks remain. No publication was executed as part of implementation.

## Scope and checkout portability corrections

- Restricted the application-prefix exception to its root module and exact same-checkout shared SDK, shipping the actual own SDK license explicitly. Similarly prefixed external modules fail closed. Mandatory helper tests and shell checks passed.
- Made workflow contracts identify the exact component module from go.mod rather than checkout directory name. Added a neutral source-checkout regression and unknown-module rejection, preserving DP publisher and IAM migrator assertions in isolated private CI.

## Exact nullable legal-notice correction

- Reused the reviewed client collector's exact nullable v1.2.0 module checksum, original header hash and authoritative Apache-2.0 supplement hash. Preserve original bytes and record the supplemental source separately; reject replacements, different versions, hash changes and prefix collisions. Other unknown licenses remain fatal.
- The native IAM production graph does not include nullable. DP production does, and CP uses the DP SDK. No exception is silently extended to nullable v1.1.0.

## Strict binary scanner qualification

- Added a source/hash/buildinfo-bound exception for the actual IAM migrator's compiler-adjacent benign validation literals. Keep raw Gitleaks reports only in memory, fail malformed/tool-error/unapproved findings, and report sanitized policy/count only.
- Added real Go ELF and mutation/additional-secret regressions, plus artifact inline-allow and ignore-file suppression regressions. Reject artifact ignore files and isolate stdin scanning. Deduplicate identical raw/merged bytes and batch non-ELF binary strings without exceptions.
- Helper tests cover notice collection and architecture targets unchanged. Production OCI scanning, Syft and independent payload reproducibility are separate evidence and must be recorded from actual runs before qualification.
- Added no-exception relative-path secret scanning. Shared OCI reference validation now protects Syft platform copies and all dormant image publishers from digest-only descriptor/media-type loss; wrong index/platform/media-type regressions fail closed.

## Complete compressed-layer metadata scanning

- Reproduced scanner bypasses in arbitrary PAX metadata and post-tar trailing
  bytes, then retained every non-regular-body tar byte alongside the separately
  inspected original file bodies. Actual seeded credentials now fail closed.
- Reproduced gzip FNAME metadata bypass. Added bounded RFC 1952 member decoding
  with zlib CRC/ISIZE validation, retaining optional fields, fixed headers,
  header checksums, trailers and inter-member padding for strict scanning.
  Legitimate Distroless FNAME layers remain supported.
- Real two-member OCI tests cover independent FNAME, FCOMMENT and FEXTRA
  credentials; malformed members and output/metadata/member bounds fail closed.
  Scanner logs never contain fixture credentials. Actual final artifact rescans
  remain required; helper evidence does not qualify different artifact bytes.
- The new raw stream exposed the public Distroless container home. Exempt only
  exact `/home/nonroot/` from the developer-home pattern, never from secret or
  other concrete scans. Private homes and a credential under that path fail.

## Native arm64 pre-final packaging evidence

- Built the exact pre-final source snapshot cfa67d75c27230a498a0f95bb69ff275727ebb9b with pinned BuildKit, bases and source epoch. Two equivalent tagged exports, the second without instruction cache (223 seconds), passed actual payload inspection and scanning.
- Platform manifests/configurations/layers/binaries/notices were identical. Attestation and full-index bytes differed and were preserved. This is not a full-envelope reproducibility claim.
- Pinned network-disabled Syft passed SPDX 2.3 coverage of all 147 production modules and Go 1.26.2 (293 catalogued packages); generated evidence was rescanned. Finalized source heads, amd64 and hosted component/full-stack suites still require separate qualification.

## Installation settings and Provider retirement

- Prepared session idle expiry, fixed CLI token lifetime and persisted Installation session policy, with browser lifecycle contracts and revision-controlled settings. Security/compiler maintenance remains a preceding separate commit. Added v2.7.0 notes with coordinated upgrade, immediate expiry and restore/forward recovery boundaries; see DECISIONS.md and LEARNINGS.md.


## 2026-11-12: IAM database TLS

- Implemented the requested local change with targeted tests and documentation. Independent planning, green and final clean-code reviews passed after correcting partial-summary availability and removing an unsupported mTLS mount example.
- TLS configuration was exercised against real PostgreSQL; UI and complete-history/permission boundaries were tested. Hosted release qualification and immutable public schema/image pins remain pending. No public publication or live deployment is established by this local checkpoint.

## 2026-11-13: Managed deployment logs, pending commit

Added explicit plaintext log authorization and real PostgreSQL-backed API coverage for wildcard denial, exact grant inheritance, and cross-environment/organization denial. See DECISIONS.md for privileged defaults and rollout ordering.


## 2026-11-13: Public IAM 2.8.0 SDK closure

- Replaced IAM shared v1.3.0 with the published v1.4.0 requirement and checksum pair; no local replacement or workspace. Public consumer qualification independently verified tag origin dc0f37d, every SDK ZIP byte and inherited EUPL license before resolution.
- Clarified breaking decrypted-log access loss, explicit role/service-user grants and IAM 2.8.0 before CP 4.1.0 / DP 4.4.0 rollout in release notes. See DECISIONS.md and LEARNINGS.md.
- Go 1.26.11 with GOWORK=off: root tidy, make generate (including shared tidy), focused uncached dedicated-grant/catalog/database-configuration tests, root all-package compile, and CI-pinned golangci-lint 2.11.4 passed. Generation changed no tracked generated files. All 42 existing candidate/stable/server-publication/workflow contract tests passed.
- Existing PR 17 covers only TLS source b5b13e1; this branch also includes reviewed dc0f37d dedicated-log permission. Full required remote CI, fresh review and publication remain separate gates; no Docker fixture was duplicated for this dependency-only closure.


## 2026-11-13: IAM 2.8.1 source recovery preparation

Added successor notes carrying reviewed 2.8 behavior and a clear use-2.8.1 upgrade direction. Version2.8.0 remains an immutable lightweight tag on unsigned3e033 and empty draft444742241; run43507431186 was cancelled before image publication, anonymous named-tag readback returned not found. It was never qualified or released. Documented exact signed landing requirement. Preserved 2.8.0 notes, SDK pins and existing gates. See DECISIONS.md and LEARNINGS.md; qualification belongs to actual future verified main source and original artifacts.

## Native pipeline source export

Prepared the Native pipeline application source export. Public artifact publication and hosted qualification are separate release steps.

## 2026-11-25: Pipeline RC documentation

Prepared customer-facing RC availability and deployment-default guidance without
runtime, schema, dependency or version changes. Focused documentation checks cover
text, links, file hashes and applicable generator templates; the full functional
suite was not rerun because the qualified application code is unchanged.
See DECISIONS.md and LEARNINGS.md for scope and documentation maintenance guidance.

## 2026-12-02: Deployment admission principal from a token file

- Built `DEPLOYMENT_ADMISSION_TOKEN_FILE` (commit 840475c): IAM provisions
  the reserved platform principal `00000000-0000-7200-8000-000000000001` at
  start with the file's token as its only, non-expiring token; 409 for API
  regenerate and delete while set; adoption and refusal rules; replicas
  converge. Design and review outcomes in DECISIONS.md, learnings in
  LEARNINGS.md. Documented in `docs/plugin-workload-identity.md` and README.
- Tests: 11 PostgreSQL-backed behaviour tests and 1 unit test. Each was
  proven to bite with a compiling mutation (17 mutations, all killed). The
  first concurrency test serialized by accident (racy mutation survived 5/5);
  the gated version kills it 5/5.
- Checks: `make generate` and `go mod tidy` without drift, `go vet ./...`,
  golangci-lint v2.11.4 (0 issues), unit tests of touched packages and the
  shared SDK, full `-tags integration ./internal/api ./internal/model` against
  PostgreSQL 17 (the CI compose image). Real-binary smoke run with NATS and
  PostgreSQL: provisioning, authentication, 409 on delete, restart, and
  refusal of a bare `randAlphaNum` file.
- Reviews: a fresh design review (duplicate-token refusal and expiry
  headroom adopted) and a fresh clean-code review at green (one token rule,
  sharper tests); outcomes and rejections in DECISIONS.md.
- Not done here: Core chart wiring, release notes for the next RC, a compose
  e2e for the start-up call. Local signed commits only; no push.

## 2026-12-02: Deployment admission principal, security review round

- Structure: aeca694 (staging mistake, only the test move) and 9adaa63
  (provisioning as a function `main` calls, server boolean for the 409
  guard, reserved UUID in `internal/model`). Behaviour: b781ae8 (UUID refused
  in every platform permission list, explicit READ COMMITTED, 16 KiB file
  bound, 30 s start-up bound, corrected docstring). Docs and logs in the
  following commit. Rationale in DECISIONS.md, learnings in LEARNINGS.md.
- New tests: HTTP read with the published client, expiry in UTC+14, 33/32
  byte boundary, 16 KiB boundary, held lock, retire path, permission-list
  refusal; the leak test now searches 16-character windows of the payload and
  of the raw bytes, raw and in hex. 23 compiling mutations, all killed; the
  explicit isolation shown under a REPEATABLE READ database default.
- Checks: `make generate` and `go mod tidy` without drift, `go vet ./...`,
  golangci-lint v2.11.4 (0 issues), all unit tests, full
  `-tags integration ./internal/api ./internal/model` on PostgreSQL 17, and a
  real-binary smoke run (no principal without the setting, refusal of the UUID
  as binding writer, provisioning, 409, restart, bare-token refusal).

- Moved the IAM candidate draft reservation after local artifact proof. Added exact-ID create and finalization guards, signed reservation recovery, per-attempt evidence names, and complete earlier-copy checks. Verified the protected candidate path and stable path contracts, certificate invocation, and an isolated TLS fixture with real Git and gh. See DECISIONS and LEARNINGS.

- Closed IAM's release-inventory and empty-draft review findings. A full authenticated release page now forces a numbered continuation even without a Link header, and the same immutable release ID must report an empty asset list before publication. The TLS fixture refused the page-2 foreign draft, repeated pages, a hidden attached asset and an assets API failure. GitHub's returned `target_commitish` remains bound for drift, including `main` for an existing signed tag.

## 2026-12-04: Console cost settings qualification

- Added the cost settings route to the optional browser fixture and documented its Core and Vault inputs. No IAM service routes changed. See `DECISIONS.md` and `LEARNINGS.md`.
- `make generate` left generated sources unchanged. Both Console drivers passed against local IAM, Core, Data Plane, PostgreSQL and Vault Transit, including the stale revision refusal and write-only key checks.


## 2026-12-04: Service-user role inputs

- Updated the IAM OpenAPI field description and regenerated associated descriptions and comments. The default Admin, seeded roles and custom roles tests passed, with CI-pinned golangci-lint 2.11.4. See `DECISIONS.md` and `LEARNINGS.md`.
