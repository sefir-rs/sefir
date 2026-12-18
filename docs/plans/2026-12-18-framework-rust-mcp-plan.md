# Sefir framework baseline and improvement plan

- **Date:** 2026-12-18
- **Scope:** entire workspace (`crates/`, `examples/`, CI, docs, release tooling)
- **Method:** Rust MCP review plus direct source/document inspection
- **Status:** proposed plan; no framework code changes in this slice

## 1. Rust MCP review baseline

The workspace was queried through the locally installed `rust-mcp-server`
0.4.1 (stdio, `--workspace .`) via MCP tools, then cross-checked against the
working tree.

| MCP tool | Result |
|---|---|
| `cargo-metadata` | Workspace metadata resolved with all features (`cargo metadata --no-deps --all-features --locked`) |
| `cargo-fmt` (`check: true`, `all: true`) | Pass |
| `cargo-check` (`workspace`, `all-targets`, `all-features`, warnings as errors) | Pass |
| `cargo-clippy` (`workspace`, `no-deps`, `all-targets`, `all-features`, warnings as errors) | Pass |
| `cargo-test` (`workspace`, `all-features`, locked) | Pass; live-service tests remain `#[ignore]` and need CI services |
| `cargo-doc` (`workspace`, `all-features`, `no-deps`, warnings as errors) | Pass |
| `cargo-deny-check` (`workspace`, `all-features`, `which: all`, locked) | Pass (`advisories`, `bans`, `licenses`, `sources` all ok) |
| `cargo-tree` (`workspace`, `duplicates`, `all-features`, locked) | Reports 15 duplicated crate pairs (see findings) |
| `rustup-show` | Stable active; 1.89.0, 1.85.0, 1.97.1, stable, nightly installed |
| `cargo-list` | Standard Cargo commands plus audit/deny/fuzz/deb; no `machete` or `hack` installed |
| `cargo-machete` | Not runnable locally (`no such command: machete`); CI does not install it either |

Snapshot size: 9 library/CLI crates (~27.1k Rust lines), 4 examples
(`hello`, `todo`, `production`, `secure-api`), a 10-chapter mdBook guide,
20 ADRs, threat model, security policy, release checklist, 3 fuzz targets, and
175 `#[test]`/`#[tokio::test]` attributes across crates/examples. No `TODO`,
`FIXME`, `todo!`, or `unimplemented!` markers were found.

## 2. Best practices already present

### Architecture and API design

- Modular workspace with a small facade (`sefir`) and focused crates
  (`sefir-core`, `sefir-macros`, `sefir-security`, `sefir-auth`,
  `sefir-openapi`, `sefir-data`, `sefir-observe`, `sefir-cli`).
- Explicit route registration (`routes![...]`), typed extractors, RFC 9457
  Problem Details, and one validation/schema source (`Validate` + `Schema`).
- Proc-macro compile-fail coverage via `trybuild`; no hidden global route
  registry; docs and MCP are opt-in.
- Data layer uses SeaORM (`Database`, `Tx`, bound `Value` statements,
  checksummed SQL migrations), with `sea_orm` re-exported for entity/query APIs.
- MSRV is explicitly declared (`rust-version = "1.89"`), SeaORM is pinned to
  1.1.x for that MSRV, and CI tests Linux/macOS/Windows plus MSRV.

### Security engineering

- Workspace lint forbids `unsafe` code; secrets use `Secret<T>` with redacted
  formatting/serialization and drop-time zeroization.
- Strong auth primitives and lifecycle: Argon2id minimums/calibration,
  asymmetric-only JWT with pinned algorithms and required `kid`/`typ`, atomic
  JWKS refresh, hashed opaque sessions/API keys/refresh tokens, CSRF
  synchronizer tokens, refresh reuse detection with linked-session revocation,
  TOTP/recovery helpers, encrypted TOTP secret storage, and recent-auth checks.
- Network hardening: default security headers/limits/timeouts/panic catching,
  deny-by-default CORS, host allowlist, trusted-proxy CIDR resolution, SSRF-safe
  HTTP client, Redis fail-closed rate limiter, bounded multipart uploads.
- Persistence hardening: hashed records only, atomic Redis Lua and PostgreSQL
  conditional-update operations, duplicate rejection, explicit expired-record
  purge methods, trusted-proxy/secret redaction rules, and documented threat
  model/security limitations.
- MCP endpoint is read-only (never executes handlers or reads app state),
  has optional constant-time static bearer auth, and is flagged by production
  preflight unless explicitly allowed.

### Testing, supply chain, and operations

- 175 test attributes across the workspace; mock OIDC provider tests; live
  Redis/PostgreSQL integration tests; browser smoke script for the admin panel;
  fuzz targets with committed corpora (email 330, validation 728, route paths
  115 inputs at snapshot time).
- Locked dependencies, `cargo audit`, `cargo deny` license/source/advisory
  policy, Gitleaks secret scan, Dependabot, GitHub Actions pinned to commit
  SHAs, least-privilege permissions, and explicit release checklist.
- Prometheus metrics with bounded labels (`method`, `status`), liveness and
  readiness checks, structured tracing, request IDs, and graceful shutdown.
- Excellent decision documentation: 20 ADRs plus public roadmap, security
  policy, threat model, release checklist, deployment guide, and templates.

## 3. Findings: non-best-practice areas and gaps

Priorities: **P0** = fix before next release/hardening slice; **P1** = needed
for a credible production/0.3–1.0 gate; **P2** = quality/ecosystem improvement.

| Pri | Finding / non-best practice | Evidence | Impact | Recommended action |
|---|---|---|---|---|
| P0 | Readiness endpoint exposes raw health-check error details to unauthenticated callers | `crates/sefir-observe/src/health.rs` (`HealthReport::to_json` includes `detail`; `readiness` returns it); `examples/production` passes `db.ping().error.to_string()` | Internal DB/network error strings can leak topology/credentials-adjacent details through `/readyz` | Redact details in public response by default; log details server-side; add opt-in `expose_details(false)` only for trusted callers; test that errors/secrets are absent |
| P0 | CI does not exercise all feature combinations or all-feature MSRV | `.github/workflows/ci.yml`: test job runs `cargo test --workspace --locked`; clippy runs without `--all-features`; docs runs without `--all-features`; MSRV matrix uses default tests | Feature-gated regressions can merge; e.g. `data`/`mcp`/`postgres-auth` interactions untested in required gates | Add required jobs: `cargo test --workspace --all-features --locked`; `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`; `cargo doc --workspace --all-features --no-deps` with `RUSTDOCFLAGS=-D warnings`; MSRV all-features; `cargo hack` feature powerset or explicit matrix |
| P0 | `SECURITY.md` has stale claims that contradict current code/features | `SECURITY.md` says MFA enrollment does not require recent reauth (example `enroll_mfa` calls `require_recent_session`); says limiter is keyed by raw account name (actual keys are SHA-256 hashes); says MCP has no built-in auth (optional static bearer exists); says fuzz harnesses have not run in CI (`fuzz.yml` nightly exists) | Users make wrong trust decisions; undermines security documentation credibility | Correct all four statements and qualify the remaining gaps precisely (per-user MCP auth, shared limiter in example, nightly versus sustained evidence); add docs-claim review to release checklist |
| P0 | “Production” template still starts with in-memory sessions, in-memory audit, and no scheduled cleanup, despite durable stores existing | `examples/production/src/lib.rs` uses `SessionManager::in_memory` and `MemoryAuditSink`; `examples/production/README.md` admits starting-point limitation; template same | Users copying the production template get multi-instance-unsafe auth/audit by default | Wire `Postgres*Store` (or an explicit durable backend), `FileAuditSink` key from `Secret`, Redis/shared recent-auth/login limiter where enabled, and a cleanup task in the production example/template; keep a clearly labelled dev-only in-memory mode |
| P1 | Migration runner lacks an inter-process deployment lock/reentrancy protection | `crates/sefir-data/src/db.rs::migrate` reads/inserts checksums in individual transactions but never acquires a PostgreSQL advisory lock | Two instances starting together can race the same migration; one fails or partially applies | Acquire a session/transaction advisory lock around migrations; add a concurrent-migrator integration test; document migration run as deployment step |
| P1 | Idempotency store has no total-byte budget and only an in-memory implementation | `crates/sefir-data/src/idempotency.rs`: `MAX_TRACKED_KEYS = 100_000`, default `max_response_bytes = 4 MiB`, `MemoryIdempotencyStore` only | Worst-case retained response memory is very large; process-local replay breaks across instances/restarts | Add configurable key + total-byte budgets with fail-closed behavior/metrics; implement Redis and SeaORM `IdempotencyStore`; add expiry/race/capacity tests and docs |
| P1 | Several config builders panic on externally supplied values instead of returning errors | `Security::trusted_proxies` panics on invalid CIDR; `Cors::allow_methods/allow_headers/expose_headers` panic; `McpConfig::bearer_token/path` assert; `ObserveConfig` paths assert | Env/config-driven startup can crash instead of a clear fail-closed configuration error; harder to test invalid input | Add `try_*`/`validate` constructors or collect validation issues; keep panics only for documented compile-time constants; add invalid-config tests and production preflight integration |
| P1 | Panic/expect hotspots need an explicit invariant allowlist | Production-side `.expect`/`panic!` hits include `PasswordHasher::default`, `LoginLimiter::default_limiter`, `MfaChallengeManager::default_manager`, `TotpSecretCipher::from_key_bytes`, `Tx` deref/commit/rollback, CORS/security builders, `ObserveConfig` path validation, and CLI path handling | One future change in an invariant can become a request/startup panic; audit burden grows | Audit each hit, convert public boundary inputs to fallible APIs, document invariants near constants, add a test/lint policy (e.g. deny new production `unwrap`/`expect` outside allowlist) |
| P1 | MCP endpoint is not tied to application identity/RBAC and has no token rotation | `crates/sefir/src/mcp.rs` + ADR-0013: read-only metadata snapshot; optional shared static bearer; hidden routes reachable via `include_hidden`/`sefir://routes`; no per-user permission check | Anyone able to reach an unprotected `/mcp` can enumerate route/schema metadata; static token rotation/revocation is manual | Add authorizer hook/extractor integration (`AuthUser`/`Rbac`/API key or custom policy), per-tool/resource permissions, optional expiring/rotating credentials, explicit hidden-route policy, audit events, and client compatibility/fuzz tests |
| P1 | Persistent MFA challenge/recovery and key lifecycle gaps remain | `MfaChallengeManager` is in-memory; recovery-code/last-step atomicity is app-owned; `TotpSecretCipher`/`FileAuditSink` keys are process/env managed without KMS/rotation workflow | Multi-instance login races/replay; key loss or rotation breaks enrollment/audit verification; no durable replay window | Define async `MfaChallengeStore` with Redis/SeaORM atomic consume; add KMS/secret-manager key-provider abstraction and key-version/rotation/re-encryption runbook; add batched/remote audit forwarding or clearly cap scope |
| P1 | OIDC integration is library-only and lacks real-provider evidence | `crates/sefir-auth/src/oidc.rs`, README/SECURITY: provider refresh tokens/back-channel logout and application callback/error handling are not built in; live-provider interoperability missing | Production OIDC integrations can drift on provider quirks; logout/session invalidation is incomplete | Add reference callback route with single-use transaction cleanup/error callbacks; provider fixture matrix (RSA/EC, skew, discovery errors); design/test refresh-token and back-channel logout; run live tests where credentials/IdPs are available |
| P1 | Multipart uploads are bounded-memory buffered only; no streaming/disk spooling, MIME/filename validation helpers, or decompression policy | `crates/sefir-core/src/multipart.rs`, SECURITY.md limitations | Large/modified uploads require app-side handling; no framework helper for upload safety; future decompression could reopen bomb risk | Add streaming/disk-spooling handler API with configurable temp storage and cleanup; MIME/magic/content allowlist and filename sanitization helpers; either keep decompression disabled with explicit request rejection/documentation or add ratio/depth limits and tests |
| P1 | External integrations/observability gaps | Roadmap unchecked: OpenTelemetry export, live provider tests, ZAP baseline, mutation-testing gate, audit counter/batched forwarding, scheduled cleanup | Cannot claim 1.0 production observability or security evidence | Implement OTLP metrics/traces behind feature; add trace/log redaction; add ZAP/DAST workflow, mutation tests on auth/security, multi-instance/leak/load tests, and recorded nightly fuzz/soak evidence |
| P2 | Dependency duplication and missing dependency hygiene tools | MCP `cargo-tree --duplicates`: 15 pairs including `base64` 0.22.1/0.23.1, `tower-http` 0.6.11/0.7.1, `syn` 2/3, `rand` 0.8/0.10, `sha2` 0.10/0.11, `getrandom` 0.2/0.4, etc.; `cargo machete` not installed/CI | Larger compile/supply-chain surface; avoidable duplicates obscure upgrade paths | Add `cargo-machete` and duplicate-tree reporting to CI; investigate avoiding direct/workspace mismatches (e.g. CLI HTTP client/deps); document unavoidable transitive pairs and set a reviewed duplicate budget |
| P2 | Documentation build/tests are not enforced in CI | 10 chapter guide with 9 Rust code blocks; CI has no mdBook build/link check/code-block test; README claims and `SECURITY.md` already drifted | Examples rot; docs can contradict behavior | Add mdBook build + link checker + doc-test harness for guide/README snippets; add a docs-review checklist to PR/release gates; update release checklist status |
| P2 | Large monolith modules/examples reduce reviewability | `examples/secure-api/src/lib.rs` ~1,543 lines and its tests ~1,310; `redis_store.rs` 1,572; `oidc.rs` 1,321; `sefir-security/src/lib.rs` 1,233 | Security-sensitive changes are harder to review and test in isolation | Split example into modules (state/auth/mfa/admin/todos/audit) and split largest library modules by responsibility; add module-level tests/documentation |
| P2 | Frontend/demo panel has known demo-only risks and third-party docs CDN dependency | `examples/secure-api/admin` demo accounts/in-memory state/English UI; Scalar docs loads from jsDelivr (`crates/sefir-openapi/src/lib.rs`) | Risk of demo deployment; CDN dependency and CSP/third-party script considerations | Keep explicit demo banner/README; add production admin template track (persistence/reauth/pagination/localization); self-host docs assets or document strict CSP/CDN allowlist recipe |
| P2 | Public API stability and release automation not yet proven | Pre-1.0 no `cargo-semver-checks`; release workflow/automation is checklist-only; org/domain/crates.io dry-runs for higher crates pending | Release can expose accidental breaking changes or manual publish mistakes | Add semver/API-diff checks, trusted publishing OIDC workflow, signed tags/SBOM/provenance, package dry-run matrix; resolve external org/domain/account prerequisites |
| P2 | MCP/tooling configuration fragmentation | OpenCode reads `opencode.json` (`mcp.servers`), while `.mcp.json` is a generic client file; `cargo-machete`/`cargo-hack` absent; root `opencode.json` was untracked before this plan | New contributors/AI clients see different server lists or missing tools | Commit/document per-client MCP config (`opencode.json` + `.mcp.json`), document rust-mcp-server caveats, and add optional tool bootstrap checks to contributor docs |

## 4. Prioritized implementation plan

### Phase 0 — Immediate hardening and guardrails (P0)

**Goal:** make the existing quality claims true, measurable, and enforced in CI.

1. **Commit OpenCode MCP configuration**
   - Keep root `.mcp.json` for clients that read it and add/track root
     `opencode.json` (`mcp.servers.rust-mcp-server`, local command
     `rust-mcp-server --workspace .`); document which file each client uses.
   - Verify with `opencode mcp list` and a stdio `initialize`/`tools/list`
     smoke check.
2. **Fix `/readyz` information disclosure**
   - Change default readiness response to expose only status and check names
     (`ok`/`unhealthy`); log `detail` via `tracing::error!` server-side.
   - Add `ObserveConfig::expose_check_details(bool)` (default `false`) for
     explicitly protected internal callers.
   - Add tests in `sefir-observe`, facade, and production example proving DB
     error text/secrets never appear in response bodies; update threat model
     and SECURITY.
3. **Correct security documentation drift**
   - Update `SECURITY.md` facts: recent reauth on example MFA enrollment,
     hashed limiter keys, optional static MCP bearer versus missing per-user
     Rbac, nightly fuzz workflow versus sustained evidence.
   - Add a “claims checked against tests/code” checklist item to
     `docs/release-checklist.md` and a doc-fact review step for auth/security
     PRs.
4. **Make CI feature-complete**
   - Add required all-features test/clippy/rustdoc jobs and MSRV all-features
     test; keep the existing platform matrix.
   - Install/run `cargo-machete`, report `cargo tree --duplicates`, and run
     `cargo hack` on `sefir`/`sefir-auth` features (or explicit matrix).
   - Build the mdBook guide, test Rust documentation code blocks, and compile
     a generated `production` template project in CI.
   - Add a coverage report (baseline before threshold enforcement) and a
     scheduled/opt-in mutation test job for auth/security.
5. **Fallible configuration boundaries**
   - Add `try_*`/`validate()` alternatives for panic-prone builders in
     `sefir-security`, `sefir-observe`, and `sefir` MCP config; route
     environment/config loading in examples/templates through them.
   - Add tests for invalid host/CIDR/CORS/token/path config and ensure errors
     are reported before serving rather than via process panic.

**Exit criteria:** all CI gates green on all-features + MSRV + Windows/macOS/
Linux; `/readyz` redaction test passes; stale security claims removed; mdBook
and generated template jobs pass; no new production `unwrap`/`expect`/`panic!`
outside a documented invariant allowlist.

### Phase 1 — Production persistence, MCP authorization, and auth hardening (P1)

**Goal:** make the production example/template actually durable and close auth
store/MCP gaps.

1. **Production template becomes durable by default**
   - Wire SeaORM PostgreSQL auth stores (`PostgresSessionStore`,
     `PostgresRefreshTokenStore`, `PostgresApiKeyStore`), `FileAuditSink`
     (key from `Secret` env/secret manager), and Redis/shared recent-auth +
     login-throttle where configured; add fallback/dev-only in-memory mode
     explicitly named.
   - Add a scheduled cleanup task for `purge_expired[_at]` with metrics/logs,
     and document deployment/migration ordering.
   - Add live PostgreSQL/Redis integration tests and a graceful-shutdown
     cleanup test for the example/template.
2. **Database and idempotency safety**
   - Add PostgreSQL advisory-lock around `Database::migrate` with concurrent
     migrator test; add `DatabaseConfig` for pool sizing/acquire/idle/max
     lifetime and a connection-leak/pool-exhaustion test.
   - Add total-byte/key budgets to `MemoryIdempotencyStore` and implement
     Redis/SeaORM-backed `IdempotencyStore` with expiry, conflict, crash/
     rollback, and concurrent-key tests; expose metrics and document limits.
3. **MCP authorization and compatibility**
   - Add an application-configurable authorizer hook using `AuthUser`/`Rbac`
     (session/JWT/API key) or custom policy, per-tool/resource permission
     checks, token expiry/rotation support if applicable, explicit hidden-route
     resource policy, and MCP access audit events.
   - Add JSON-RPC depth/size fuzzing, rate-limit tests on `/mcp`, and a
     compatibility smoke matrix for popular MCP clients; document static
     bearer limitations and production preflight behavior.
4. **Persistent MFA/recent-auth and key lifecycle**
   - Define async `MfaChallengeStore` and `RecentAuthStore`/`LoginThrottle`
     for PostgreSQL/Redis (Redis exists; add Postgres equivalents or shared
     trait implementations), with atomic consume/replay/capacity tests.
   - Add a key-provider abstraction for secret-manager/KMS-backed
     `TotpSecretCipher` keys with versioned rotation/re-encryption procedure;
     add `FileAuditSink` key rotation or documented forward-only procedure and
     batched/remote forwarding design.
5. **OIDC/auth evidence**
   - Add reference callback/error routes with single-use transaction cleanup;
     provider fixture matrix for RSA/EC, discovery errors, nonce/azp/at_hash/
     clock-skew cases; design and test provider refresh-token/back-channel
     logout or mark explicitly out of scope for 1.0.
   - Add live-provider tests when credentials/test IdPs are available; add
     mutation testing threshold and auth attack-matrix automation.

**Exit criteria:** production template survives restart and multi-instance
tests with durable auth/audit/limiter state; concurrent migration/idempotency
tests pass; MCP rejects unauthorized tool/resource requests and is covered by
fuzz/client tests; no open high auth-store/MCP gaps; mutation score target met
on critical auth/security modules.

### Phase 2 — Reliability, uploads, observability, and maintainability (P1/P2)

1. **Uploads and HTTP boundary**
   - Add streaming/disk-spooled multipart handling with temp-file cleanup,
     configurable storage limits, MIME/magic/content validation helpers, and
     filename sanitization.
   - Decide request decompression policy: either explicitly reject unsupported
     `Content-Encoding` with `415` and document, or add bounded decompression
     with bomb-ratio/depth limits and tests.
   - Add JSON nesting/size depth guards and fuzz targets for multipart,
     headers, query/path, MCP JSON-RPC, JWT/cookie parsing.
2. **Observability and performance**
   - Add `sefir-observe` OpenTelemetry metrics/tracing export behind an
     optional feature, trace propagation, bounded metric cardinality guard for
     custom labels, and log-redaction guidance.
   - Add load/soak tests for HTTP, PostgreSQL pool, Redis limiter/auth stores,
     and MCP; publish methodology and latency/throughput budgets; fix any
     connection/task leaks.
3. **Data-layer evolution**
   - Decide `sea-orm-migration` adoption versus the current checksummed SQL
     runner; document why. Keep SQL migrations until a concrete need for the
     SeaORM DSL justifies migration.
   - Evaluate multi-backend demand (MySQL/SQLite) and SeaORM 2.x upgrade
     trigger when MSRV rises to 1.94; add typed entity examples/tests to docs.
4. **Code and docs quality**
   - Refactor `examples/secure-api` and the largest modules (`redis_store`,
     `oidc`, `sefir-security`) into cohesive submodules; add public API/error
     type consistency audit.
   - Add security cookbook, FastAPI/Axum migration guide, test all documentation
     code blocks in CI, and refresh roadmap/threat-model statuses.
   - Add `cargo-semver-checks` baseline and API deprecation policy before 1.0.

**Exit criteria:** upload handler streams to disk with cleanup tests;
decompression policy tested/documented; OTel optional feature tested; load/soak
and docs/CI gates green; API/diff checks available.

### Phase 3 — Release, supply chain, and external evidence (1.0 gate)

1. **Release automation**
   - Add CI/release workflow for crates.io trusted publishing (OIDC), signed
     tags/releases, CycloneDX SBOM, provenance, package dry-run in dependency
     order, and checksum/signature verification instructions.
   - Enable dependency-review action on PRs and consider `cargo-vet` alongside
     `cargo audit`/`cargo deny`.
2. **Security evidence**
   - Run ZAP baseline/DAST against an example app and record reports; add
     threat-model v2; sustain nightly fuzz runs and record duration/corpus
     evidence; publish mutation/coverage thresholds.
3. **External prerequisites**
   - Register `sefir-rs` GitHub org/repo, reserve crate names, configure
     branch protection/private vulnerability reporting/secret push protection,
     obtain domain `sefir.rs` (or change metadata URIs first), and schedule an
     independent security audit if resourced.

**Exit criteria:** release checklist fully checked; reproducible signed release
with SBOM/provenance; no open critical/high findings; sustained fuzz/soak and
ZAP reports recorded; independent audit result or explicit unaudited labeling.

**Implementation progress (updated 2026-12-19):**
- Phase 0 (commit `dc2ad69`): readiness redaction, docs drift, CI
  all-features/MSRV/mdBook/machete/duplicate/template gates, fallible config
  builders, panic/allowlist review.
- Phase 1: advisory migration lock, `DatabaseConfig`, idempotency entry/byte
  budgets, durable production auth/audit/cleanup, MCP authorizer (ADR-0021);
  shared Redis/PostgreSQL idempotency stores (ADR-0022); MCP RBAC adapter,
  operation-aware hook, hidden-route policy, HTTP-boundary tests, handshake
  conformance and `mcp_json` fuzz target (ADR-0023); persistent MFA
  challenges, recent-auth/login-throttle stores and shared wiring (ADR-0024);
  key provider/versioned cipher/audit key rotation (ADR-0025); OIDC callback
  helpers, store, RSA/EC/error/skew fixtures and provider refresh/logout scope
  decision (ADR-0026).
- Phase 2: disk-spooled `SpooledMultipart`, upload validation helpers,
  415 `Content-Encoding` policy and `multipart` fuzz target (ADR-0027); OTLP/
  HTTP JSON metrics/traces export, W3C trace propagation, bounded span buffer,
  custom metric cardinality cap and preflight config/debug checks (ADR-0028);
  compiled security cookbook and FastAPI/Axum migration guide.
- Phase 3 & ongoing: release/SBOM/ZAP/mutation/load-soak automation hooks
  (ADR-0029); batched/remote audit spooling, `MfaFactorService` stores,
  mounted key-ring provider, admin user CRUD backend, bilingual EN/TR admin
  SPA and browser smoke coverage (ADR-0030).
- Remaining explicit blockers/non-goals: external org/domain/crates.io trusted
  publishing, interactive third-party MCP/OIDC live credentials and ZAP/
  mutation/sustained soak-fuzz evidence, independent security audit and
  `cargo-semver-checks` baseline (all external); managed cloud KMS SDK
  provider (external credentials); framework HTTP TOTP endpoints and a
  persistent production admin SPA (application/product-owned; reference
  handlers/panel use a demo store — ADR-0030); `minimal`/`rest` templates
  have no auth stores requiring cleanup.

## 5. Recommended first implementation slice

If work proceeds sequentially, take these in order:

1. `/readyz` redaction + tests (`crates/sefir-observe`, facade/production
   tests).
2. `SECURITY.md`/threat-model wording fixes + release-checklist doc-claim
   gate.
3. CI all-features/MSRV/clippy/doc jobs + `cargo-machete`/duplicate-tree +
   mdBook/template compile checks.
4. Fallible config builders and panic-allowlist audit.
5. Migration advisory lock + `DatabaseConfig` + concurrent migration test.
6. Idempotency byte budget + shared store trait implementations.
7. Production example/template durable auth/audit/cleanup wiring.
8. MCP RBAC/authorizer hook + large/deep JSON fuzz/client tests.
9. Persistent MFA challenge store + recent-auth/shared limiter wiring + key
   rotation/provider abstraction.
10. OTel export, streaming uploads, docs/CI expansion, then release automation
    and external evidence gates.

External blockers remain: GitHub organization/domain ownership, crates.io
names/publish credentials, live third-party OIDC provider access, and an
independent audit. These are marked external in the plan and should not be
claimed as verified by local checks.
