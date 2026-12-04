# Learnings

- Upgrade helpers must expose their current-image build context explicitly, or
  they bypass otherwise verified disposable-source preparation and its receipt.

- go-licenses v2.0.1 does not recognize the SDK root EUPL text. Exact declared SDK provenance must be handled explicitly; external unknown licenses remain fatal.
- gitleaks directory scans skip binary files. Stream printable binary strings through the same pinned scanner, without saving extracted secrets.
- Standard-library packages have no Go module record. Dependency notice collection must not treat their package paths as external modules.
- Published golib and graph modules use the same EUPL text. Explicit declarations must enumerate actual module identities, never use an owner-wide exception. Prefix-based classifier exclusions need collision guards.
- A content-only private-reference scan misses sensitive names. Scan relative artifact paths and rescan the complete generated evidence staging tree before publication.
- BuildKit local OCI exports need an explicit image name/tag to populate attestation subjects. An untagged export is not qualified evidence and is not a valid substitute in a tagged reproducibility pair.
- Go's adjacent string pool can create a secret-rule match across benign source literals. Require exact per-file evidence and source/build-metadata binding, never suppress a whole rule or binary class.
- Gitleaks8.30.1 always loads the scan target's .gitleaksignore even with --gitleaks-ignore-path /dev/null. Reject artifact ignore files explicitly, disable inline allow comments and isolate stdin scanner working directories.
- ORAS local-layout digest-only resolution can return application/octet-stream and omit image dependencies. Resolve a descriptor-verified root tag, select the platform and verify its destination manifest and blobs. Unprivileged Syft needs a writable mode1777 temporary filesystem and explicit cache location.
- Parsed tar entries omit arbitrary PAX fields and trailing bytes; gzip decompression also discards optional wrapper fields. Scan retained non-body tar bytes and every validated gzip member's wrapper separately from executable bodies.

## Installation settings and Provider retirement

- Background polling is not physical input. Browser activity, absolute lifetime and device-login expiry require separate rules; a policy transition must prune expired credentials before any extension.


## 2026-11-12: qualification boundaries

- A paginated first page cannot prove version absence. Complete catalogue summaries require version-read permission, not just catalogue read access.
- `require` prevents plaintext fallback but does not generally authenticate server identity. CA verification uses existing driver settings; a private-key mount needs its own restrictive permissions.

## 2026-11-13

New sensitive read permissions must be excluded from level wildcards, otherwise Viewer and Deployer inherit them. IAM root tests resolve the published shared module by default. Temporary workspaces can qualify coordinated changes before SDK publication, but release closure requires the real public SDK pin with `GOWORK=off`, no local replacements, and public checksum resolution.


## 2026-11-13: Landing signatures

GitHub rebase landing can discard locally signed branch commit signatures. Existing original-image consumer verifies exact HEAD with git verify-commit; signed ancestry or equal tree is insufficient. Existing official GitHub web-flow key and dedicated keyring verify normal squash signatures.

## Native pipeline source export

Keep the released application source and its public SDK contracts aligned; preserve existing compatibility exports.

## 2026-11-25: Pipeline RC documentation

Put availability guidance at feature entry points and keep operational limits explicit.
Customer guidance must avoid internal experiment history and private environment details.
For generated documentation, preserve notices in the source templates while retaining
dynamic schemas, examples and imports.

## 2026-12-02: Deployment admission principal from a token file

- The gateway check classifies a bearer token by prefix: only `SU-` reaches
  service users; anything else is looked up as a session. A token supplied
  from outside must carry the prefix, and Go's base64 decoder skips CR/LF and
  accepts non-zero trailing bits, so validate by re-encoding the decoded bytes.
- `current_token_sha256_hash` is not unique. Any externally supplied token
  must be checked against other holders, or authentication picks one at
  random.
- A "never" timestamp near year 9999 needs headroom: a time zone conversion
  east of UTC pushes 9999-12-31T23:59:59Z into year 10000, which Go's JSON
  encoding refuses.
- Goroutines released together on a fresh `database/sql` pool still run one
  after another, because each opens its own connection. A racy check-then-
  insert survived such a test 5 of 5 times. Hold the replicas at a table lock
  until `pg_locks` shows every one waiting, then release them; the same
  mutation then fails 5 of 5 times.
- `git add` with one path that no longer exists (a file just moved with
  `git mv`) fails the whole command, and the commit that follows holds only
  what was staged before. Check `git diff --cached --stat` right before every
  commit, not only `git status`.
- `INSERT ... ON CONFLICT DO NOTHING` under a REPEATABLE READ default does not
  wait-then-skip like READ COMMITTED: a replica fails with 40001. Set the
  isolation a convergence argument depends on explicitly.

- The published IAM workflow's draft reservation preceded builds and could strand a candidate before any OCI copy. GitHub attempt job data gives terminal step conclusions even when a skipped step has timestamps. Artifact metadata provides a run ID and digest, while the verified Fulcio leaf provides the attempt.

## 2026-12-04: Console cost settings qualification

- Fresh IAM worktrees need `make generate` before compiling integration tests because existing test mocks are ignored. The real browser fixture runs each driver in independently initialized PostgreSQL schemas.


## 2026-12-04: Service-user role inputs

- The creation API defaults to organization Admin only when the decoded role list pointer is nil.
