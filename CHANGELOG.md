# Changelog

All notable changes to **File Gate** are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/), and this project adheres to
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.17.3] - 2026-12-29

### Changed
- Removed duplicate checks from GitHub Actions. Drupal.org runs the shared Drupal checks.
- The optional MCP submodule supports MCP Sentinel 2.22 or later and 3.x
  (`>=2.22.0, <4.0.0`), and CI tests both. The tools now
  require Sentinel's exfiltration-guard service, so a missing guard stops the
  tool instead of skipping the profile's response-size cap. CI installs
  `drupal/core` in place of `drupal/core-recommended`, which pins a
  `masterminds/html5` version that Composer blocks over security advisories.

### Fixed
- Complete grant transactions explicitly on Drupal 11.5, including nested savepoints.

## [1.17.2] - 2026-12-23

### Security
- Gate decisions now read a file's current references. Core's
  `FileReferenceResolver` keeps references for the life of the process, so a
  long-running process (Drush, cron, queue workers, batch) could decide access
  on references read before the file was attached to a gated field.
  `file_gate.file_references` is now a File Gate service that extends core's
  resolver with a private memory cache it clears before each lookup.

## [1.17.1] - 2026-12-22

### Removed
- The bundled copy of core's `FileReferenceResolver` for cores without it.
  `file_gate.file_references` is now an alias of core's
  `Drupal\file\FileReferenceResolver` service, which every supported core
  provides and which File Gate already used on Drupal 11.4 and later.
- The procedural `hook_requirements()` and
  `hook_field_storage_config_presave()` bridges for Drupal 10. Drupal 11.4
  runs only the `#[Hook]` implementations.
- Checks for `RequirementSeverity`, `getOriginal()` and
  `Transaction::commitOrRelease()`, which every supported core has.
- Tests, CI configuration, and coding-standards and static-analysis
  configuration from release packages (`.gitattributes` `export-ignore`).

## [1.17.0] - 2026-12-22

### Changed
- Requires Drupal 11.4 or later. Drupal 10.6 and 11.3 reached end of life upstream on 2026-12-11; earlier releases of this module remain available for sites still on them.
- Requires PHP 8.3 or later, matching the Drupal 11.4 requirement.

## [1.16.0] - 2026-12-21

### Added
- `GateMethodBase` now implements `mint()` and returns NULL, the live-decision
  default. A gate method that decides access in `grants()` no longer needs its
  own `mint()`. The bundled authenticated, OTP, form and commerce methods
  inherit it; their behavior is unchanged.

### Docs
- The PIV/CAC + WebAuthn design note now matches the shipped
  `signedClaimKeys()` / `extraMintClaims()` seam and `ContextualMintInterface`
  instead of describing a pending claim-key refactor and a never-shipped
  `AssuranceAwareGateMethodInterface`.

## [1.15.3] - 2026-12-18

### Changed
- File Gate MCP list and revoke tools now share the field-key and grant-id
  input patterns as named constants instead of pasting the same regex in each
  attribute and in `run()`. Accepted inputs are unchanged.

## [1.15.2] - 2026-12-17

### Changed
- Enrolled grant fields now keep grant records, use counters, kill horizons and
  the field protection marker in File Gate tables instead of core's shared
  `key_value_expire` table, so a host can protect them at the database level.
  Update `file_gate_update_10003` moves existing enrolled rows in one verified
  transaction and refuses on any disagreement. Cron removes expired rows.
  Ordinary fields are unchanged.
- Module info files now declare the PHP floors Drupal's installer actually
  enforces (`8.2` on the base module, `8.3` on the 11.4-only submodules). A
  tarball enable on an older runtime is refused instead of fatalling on
  `readonly` classes. The Composer constraint is unchanged (`>=8.2`).

### Docs
- Operator-facing README usage-limit copy now matches `GrantLockTrait` /
  SECURITY.md (locked, fail closed). The 1.12.0 ADR/SECURITY alignment
  already said this; README still described unlocked / approximate limits.
- Runtime source comments no longer suffix explanations with GitHub or
  drupal.org ticket ids. Tests, CHANGELOG, and docs still carry those links.
- Runtime comments that still named a drupal.org ticket, described the removed
  grant-expiry claim, or treated the gated-field form and import validator as
  the only write-path guards now match shipped behavior.

## [1.15.1] - 2026-12-07

### Changed
- API and audit docs now match shipped 1.12+ HTTP/audit behaviour. Mint
  `503` covers a missing signing secret or a failed `audit_require_keyed`
  append. Download documents that same keyed `503` (generic body, no
  bytes). The audit operations table and `FileGateAudit::log()` list
  `otp_session` and `grants_revoke_bulk` instead of unused `bridge` /
  `webauthn_register` verbs.

### Fixed
- Uninstall now deletes the durable primary-fields marker collection
  (`file_gate_grant_primary_fields`). Drupal core never drops expirable
  key-value stores, so leftover markers survived uninstall and, after a
  reinstall, `GrantParticipation::protectsField()` treated those fields as
  protected with no enrollment.

### Tests
- The supported-core job now qualifies against Drupal core 11.4.14, the release that fixes SA-CORE-2026-019; the 11.4.13 pin could no longer be installed because Composer blocks it for that advisory. `FileReferenceResolver::getReferencingRevision()` reads the loaded revision as the wider entity type, so PHPStan on core 11.4 no longer reports the fieldable check as always true while 10.6 and 11.3 keep the same runtime guard.

## [1.15.0] - 2026-11-21

### Security
- Five more answers no longer tell a caller whether a file or grant exists or is
  in scope. Revoke answers a grant outside the secret's scope like an unknown one
  (404, was 403). An unpublished media host is reported only to a secret that
  could mint its file. The OTP session endpoint, which takes no secret, gives the
  same 403 for an unknown file, a file that is not OTP-gated and a wrong passcode
  (was 404, 422 and 403). The multi-field answer lists only the fields the secret
  may mint, and a secret that may mint exactly one needs no `field`. Scope
  refusals on passcode requests and revokes are now audited as `otp_denied` and
  `revoke_denied`. A client that branches on the old statuses needs updating.

## [1.14.0] - 2026-11-21

### Security
- The mint and OTP request endpoints answer a field-scope refusal with the same
  404 as an unknown file, instead of 403. A named secret can no longer tell an
  existing out-of-scope file from a missing one. The refusal is still logged and
  audited as `mint_denied`. A client that treats 403 from these endpoints as the
  refusal must treat 404 the same way.

## [1.13.0] - 2026-11-18

### Added
- A site can coordinate usage-limited Signed URL and Assurance grants with a
  host transaction for a named credential and field. File Gate still signs,
  spends, and revokes the grants.

## [1.12.1] - 2026-11-04

### Changed
- Assurance operator docs match shipped fail-closed `allowed_subjects` (empty
  denies), list all four `verify_at` values, and state that WebAuthn enrollment
  RP comes from `$settings['file_gate.webauthn']` (or JSON `rp`), not the field.
  Field settings forms no longer show ticket ids in descriptions.
- Assurance design note `docs/design/piv-cac-webauthn.md` now matches shipped
  defaults: `verify_at: redeem` (Model B, plain-link + `FG_AB` session bridge).
  A1 remains trust-the-secret-holder (`verify_oidc_at_mint` off); A2 stays
  opt-in. A valid bridge cookie satisfies later downloads until expiry without
  repeating OIDC, DPoP, or introspection (`bridge: false` checks every
  download). Native WebAuthn verifies the assertion locally and does not
  attest the authenticator or certify AAL3.

## [1.12.0] - 2026-10-29

### Changed
- Use independent changelog fragments for pull requests and the shared validator for lossless release preparation.
- Install config now ships an empty `introspection_client_secret` to match
  schema. ADR usage-limit wording matches `GrantLockTrait` / SECURITY.md
  (locked, fail closed). CONTRIBUTING phpcs uses `phpcs.xml.dist`; phpunit
  covers unit tests and submodule suites.
- The File Gate keys page (`/user/{user}/file-gate-webauthn`) is self-only.
  Administrators are denied (403) on another account's page; the form lists
  the current user's credentials. JSON APIs were already current-user-only.

### Removed
- Unused `gexp` claim on the assurance session-bridge cookie (`FG_AB`).
  Grant expiry already clamps cookie `exp` and `isSatisfied()` checks
  that `exp`. Cookies minted with `gexp` still verify; the key is ignored.

### Security
- WebAuthn enrollment JSON POSTs (register/options, register,
  credentials/delete) require Drupal's `X-CSRF-Token` header. The
  account form sends the session token. `deleteCredential` re-checks
  register-or-administer. Grant-bound assert routes are unchanged.
- Audit Chain rows no longer store original filenames in `label` (they use an
  opaque `file:<id>` instead). Optional `audit_require_keyed` (default off)
  refuses mint and download with HTTP 503 when a signed audit append fails.
- OTP redeem no longer accepts `email` or `otp` query parameters. Present the
  passcode in the JSON body of `POST /api/file-gate/otp/session`, then download
  with the `FG_OTP` cookie. A query-string passcode is denied so it cannot
  land in access logs or browser history.

## [1.11.7] - 2026-10-23

### Changed
- Assurance README Model B front-end section matches shipped plain-link
  redeem (`docs/assurance-redeem.md`); `fetch` + Bearer is an API-client
  option, not the required path. Security notes no longer call RFC 7662
  introspection a future addition; `introspect` is the shipped opt-in.
- Keycloak journey C, native WebAuthn redeem, and `file_gate.audit` docs
  match shipped behavior: same-origin SSO bridge (`session_bridge_sso`,
  `trySessionBridge` / `SessionOidcToken`), assert options then assert,
  and chain-only audit writes.
- Requirements name Drupal 12, which the base module already declares.
  `file_gate_mcp` stays on `^11.4` because Tool API declares
  `^10.5 || ^11`.

## [1.11.6] - 2026-10-19

### Removed
- Unused GET `/api/file-gate/webauthn/credentials` (`listCredentials`) and
  unused `userHandle` in enrollment `drupalSettings`. The account form lists
  credentials server-side; enrollment JS never reads `cfg.userHandle`.
- Drupal 10 `hook_requirements` bridges from `file_gate_assurance` and
  `file_gate_commerce`. Both submodules require `^11.4 || ^12`, so the
  `#[LegacyRequirementsHook]` shims never ran. The base module still
  keeps its Drupal 10.6 bridge.

### Changed
- `file_gate_assurance` and `file_gate_commerce` runtime requirements use
  `RequirementSeverity` directly. Both submodules require `^11.4 || ^12`,
  where the enum exists; the `enum_exists()` integer fallbacks remain only
  on the Drupal 10.6 base module.
- Assurance download and bridge 401 challenges share one RFC 9470 builder.
  Each path still returns its own `error_description`; only the download
  JSON includes `step_up`.
- Design note `piv-cac-webauthn.md` records A2 mint-time OIDC as shipped
  opt-in (`verify_oidc_at_mint`, `MintTimeOidcInterface`,
  `Assurance::assertMintTimeOidc`). Audience via RFC 8693 / IdP mapper
  remains an operational requirement.
- MCP `file_gate_status` README row names the findings as base-module
  runtime findings.
- Supported-core path-repo pin is 1.11.5.
- `AssuranceVerifier` uses `ASYMMETRIC_ALGS` for DPoP and OIDC (the
  `DPOP_ALGS` / `OIDC_TOKEN_ALGS` aliases are gone).
- `FileGateMetrics::hasDataSource()` is private.

## [1.11.5] - 2026-10-15

### Fixed
- **Submodule runtime requirements now register.** `file_gate_assurance` and
  `file_gate_commerce` defined `hook_runtime_requirements` only in `.install`,
  which Drupal never discovers. Both now use `#[Hook('runtime_requirements')]`
  classes, with the Drupal 10 `hook_requirements` bridge the base module uses.
  Status report findings for a missing JWT library, missing WebAuthn library,
  or missing Commerce entity type can appear again. Rebuild caches after
  updating (`drush cr`): the compiled container still lists the removed
  functions until it is rebuilt.

### Changed
- Call sites of `MintStoredField::pin()` point at that method instead of
  restating the pin rules.

## [1.11.4] - 2026-10-14

### Security
- **Token redeem pins the signed/stored field.** Token `allowsField()` now
  uses `MintStoredField::pin()` (signed `fld`, else the token-store row),
  matching download, signed URL, and the assurance bridge. An unsigned JSON
  body `field` / `fld` is ignored. `fromSignedClaim()` is private to `pin()`.
  The README trust-boundary section no longer claims identity-aware mint
  and field-scoped secrets are unbuilt: both are shipped opt-in
  constraints, not a default ACL.

## [1.11.3] - 2026-10-03

### Fixed
- **Mint and language-prefixed token endpoints beside simple_oauth.**
  `AuthorizationShield` exact-matched only `/api/file-gate/download` and
  `/api/file-gate/assurance/bridge`, so a language prefix skipped the
  stash and a global provider 401'd the IdP Bearer before the controller.
  Mint (`verify_oidc_at_mint`) sends the same header and was not in the
  list. The shield matches download, the assurance bridge, and mint
  exactly, or with one configured path-prefix language. A longer prefix
  is not a File Gate route and keeps its Authorization header. Bearer/DPoP
  is stashed; Basic and `X-File-Gate-Secret` stay on the request.
  `file_gate.mint` pins `_auth: ['cookie']` for non-global providers.
  Minted redeem paths keep the request base URL and omit the language
  prefix.

## [1.11.2] - 2026-10-02

### Changed
- Drupal.org GitLab CI stays green. The project cspell dictionary covers
  the module's unknown words, and the previous-major composer lane no
  longer fails the pipeline.

## [1.11.1] - 2026-10-01

### Fixed
- Unlimited signed URL grants (`max_uses=0`) pin the mint-resolved field as a
  signed `fld` claim. Redeem has no inventory row for those grants, so
  `allowsField()` used unpinned `getGateForFile()` and could pick another
  `signed_url` field on the same file. Scope now follows the HMAC-validated
  claim (`referrer_lock` and `assurance` inherit). An unsigned `field=`
  query, a JSON body `field`, and a `token` query cannot select another
  field's settings while `fld` is present. OTP issue still reads its body
  field through `fromRequest()`.

## [1.11.0] - 2026-10-01

### Changed
- https://www.drupal.org/project/file_gate/issues/3627119: Support the base module on Drupal 10.6/PHP 8.2 and Drupal 11.3/PHP 8.3.
  Older core uses a revision-aware file-reference backport; Drupal 11.4
  retains the native resolver. Historical references, field authorization,
  download refusal and runtime security findings retain their existing rules.
  Optional submodule requirements remain unchanged.

## [1.10.5] - 2026-09-30

### Fixed
- Redeem pins the mint-stored field. Download, signed-url and token
  `allowsField()` checks, OTP, and the assurance bridge / WebAuthn
  controllers called unpinned `getGateForFile()`, which picks the
  lexicographic winner among two `signed_url` fields. A named secret
  scoped to `field_whitepaper` then failed scope against `field_nda`.
  Scope now follows the field stored on the grant row.

## [1.10.4] - 2026-09-29

### Fixed
- Mint stores the field resolved for that request. Signed URL and token
  grants had called the resolver again while recording the grant, which
  can select a different field of the same method when one file sits on
  two gated fields. Revoke scope now follows the field that minted the
  grant.

## [1.10.3] - 2026-09-28

### Fixed
- A stored `download_flood_limit` of 0 now disables the per-IP deny flood.
  The controller had read the limit with `?:`, so 0 fell back to 120 even
  though the settings form and schema already treat 0 as off. A missing
  limit still defaults to 120.

## [1.10.2] - 2026-09-24

### Fixed
- MCP grant revoke lets `GrantInventory::revokeJti()` size the kill mark.
  The tool had passed its own `max(DEFAULT_KILL_TTL, remaining + 3600)`,
  which ignored a kill mark already stored for that grant.

## [1.10.1] - 2026-09-19

### Fixed
- Revoke takes the same `file_gate_redemption:<jti>` lock that
  `SignedUrl::consumeUse()` holds. Without it, a redemption that read the
  counter before the kill mark was written could overwrite the mark and leave
  uses. If the lock cannot be taken, revoke fails: the HTTP routes answer 503
  with Retry-After, and the MCP revoke tool returns its fixed refusal.
  Uninstall also deletes the kill-mark expiry collection.
  [#3624474](https://www.drupal.org/project/file_gate/issues/3624474)

## [1.10.0] - 2026-09-19

### Added
- Optional `file_gate_mcp` submodule: five Tool API plugins governed by MCP
  Sentinel. `file_gate_status`, `file_gate_file_gate`, `file_gate_grants_list`
  and `file_gate_metrics` are read-only; `file_gate_grant_revoke` revokes one
  grant and refuses a grant id recorded against another field. No tool returns
  secret material, a file path, a URL or a grant token. The base module's
  dependencies are unchanged, and neither package is in `require-dev`: MCP
  Sentinel cannot install on Drupal 12, so the submodule's tests skip when the
  two are absent. The submodule requires Tool API and MCP Sentinel
  and declares Drupal `^11.4` only, because MCP Sentinel does not declare
  Drupal 12 yet.
  [#3624444](https://www.drupal.org/project/file_gate/issues/3624444)
- `file_gate.gated_field_overview` service (`GatedFieldOverview::fields()`)
  lists gated fields with their method and storage scheme. The settings form
  now reads from it, so the form and the status tool describe the same set.

### Fixed
- **Uninstall drops leftover grant stores.** `hook_uninstall()` on
  `file_gate`, `file_gate_assurance`, and `file_gate_form` deletes the named
  expirable key-value and private-tempstore collections (token hashes, grant
  inventory, redemption kill-marks, OTP rows, DPoP jtis, WebAuthn challenges,
  form grants). Drupal core does not drop those collections, so they used to
  remain after the module was removed.
- A field storage marked gated on a file scheme other than `private` is now
  refused at save, on every write path. It was refused only by the field form
  and at configuration import, so the entity API, a recipe, an update hook,
  `drush config:set` or a configuration tool could write it, and the files
  stayed public. An entity save throws `GatedPublicSchemeException` before
  anything is written. A raw configuration write is put back and then throws,
  because core has no event before it. The configuration schema carries the
  same rule as the `FileGateGatedFieldScheme` constraint. A site already in
  this state can still load, edit and re-save the field unchanged, and stays
  an error on the status report; only a save that creates the combination or
  moves it to another non-private scheme is refused. In the field form,
  removing gating and choosing the public scheme in one submit still works,
  and a public field that already holds files still cannot be gated. Each
  refusal is recorded as a `field_gating_refused` audit event when
  `audit_chain` is installed.
  [#3624449](https://www.drupal.org/project/file_gate/issues/3624449)
- The two status report findings (gated fields on a public file system, and
  named secrets with no field scope) move from `hook_requirements()` to
  `hook_runtime_requirements()`. Drupal 13 stops calling the procedural hook,
  and nothing fails when it does: both findings would have left the status
  report without an error. Same keys, titles, severity and text. Removes the
  Drupal 11.3 deprecation notice for `file_gate_requirements`. Rebuild
  caches after updating (`drush updatedb` or `drush cr`): the compiled
  container still lists the removed function until it is rebuilt.
  [#3624429](https://www.drupal.org/project/file_gate/issues/3624429)
- A revoked signed_url grant could be redeemed again when it outlived its kill
  mark. Revoke wrote the mark for 30 days, or for the caller's `ttl`, and
  removed the grant from the inventory list. A grant with a longer life became
  redeemable once the mark lapsed, with nothing left to show it. The mark now
  lasts until the grant's stored expiry plus one hour. A caller `ttl` can
  lengthen it and cannot shorten it below that. A revoke for a grant with no
  inventory record keeps the 30-day default. Revoking the same grant again
  never shortens the mark the first revoke left. Single and bulk revoke share
  the rule. No API change.
  [#3624450](https://www.drupal.org/project/file_gate/issues/3624450)

### Changed
- `file_gate_requirements()` is removed. It was a hook implementation, not an
  API; code that called it should invoke `runtime_requirements` through the
  module handler. The tests now do, and assert the implementation exists,
  so they fail if the hook stops running.
- `GrantInventory::forget()` is private. The only caller was `revokeJti()`.
- Revoke and the token kernel tests read `Token::TOKEN_COLLECTION` instead of
  a third copy of `'file_gate_tokens'`.

## [1.9.2] - 2026-09-18

### Fixed
- **Single-jti revoke is field-scoped.** `POST /api/file-gate/revoke` with
  `{"jti":"…"}` now loads Grant Inventory meta and requires `allowsField()`
  (plus matching `k` for a named secret) before spend/forget — the same
  privilege model as token revoke, grant list, and bulk revoke. Out-of-scope
  credentials receive `403`; missing meta is `404` so a foreign jti is not
  confirmed and is not spent.

## [1.9.1] - 2026-09-16

### Fixed
- **Single-jti revoke now drops grant inventory.** `POST /api/file-gate/revoke`
  with `{"jti":"…"}` spent the grant but left it listed on
  `GET /api/file-gate/grants` until natural expiry. Both revoke paths now
  share one `GrantInventory::revokeJti()` helper that writes the spent
  counter and `forget()`s the row. The default kill-mark TTL is 30 days on
  both paths (single-jti was 24 hours).

## [1.9.0] - 2026-09-15

### Removed
- **Dead public helpers on the mint/OTP/assurance path.**
  `FileGateAudit::isAvailable()`, `OtpSession::boundEmail()`,
  `SessionOidcToken::isAvailable()`, and `SessionBridge::clearCookie()`
  had no callers. OTP `grants()` no longer reads a POST body for email/otp
  — the download route is GET-only; query and `FG_OTP` cookie redeem are
  unchanged.

### Changed
- **Mint and OTP share one `FileTargetResolver`** for file UUID, media
  UUID, and unpublished-host resolution.
- **`SignedUrl` and `Token` share one `resourceId()` helper.** The HMAC
  binding (`<uuid>|<normalized-uri>`) is unchanged.
- **Grant inventory reads the secret id via
  `SecretRegistryInterface::REQUEST_ATTR_SECRET_ID`.**
- Maintainer author homepage now points at the drupal.org profile.

## [1.8.0] - 2026-08-27

### Fixed
- **A field-settings form save no longer strips `require_identity_mint` on
  non-assurance methods (d.o #3619534).** The setting is enforced by the
  mint controller for every gate method, but only `assurance` exposed it —
  `signed_url` and `token` rebuilt their settings from their own form
  values, so a config-imported `require_identity_mint: true` was silently
  removed by any editor pressing Save on the field configuration form,
  downgrading identity-bound grants to unbound signed URLs with nothing
  logged. Every mintable method (`signed_url`, `token`, and by inheritance
  `referrer_lock`) now exposes the checkbox and round-trips the value;
  `assurance` inherits the control instead of duplicating it. A kernel
  test pins the round-trip in both directions for all three methods.
- **The grants inventory routes honour the configured flood settings (d.o
  #3619535).** `GrantInventoryController` read `mint_flood_limit` /
  `mint_flood_window` — keys that do not exist in the schema — so every
  configured value was silently ignored in favour of the hard-coded 50/60
  fallback. Both inventory routes now read `flood_limit` / `flood_window`,
  the same keys the mint route applies, and a kernel test pins that a
  configured limit actually throttles.

## [1.7.0] - 2026-08-20

### Added
- **Identity-aware mint: User hosts, field view, nested parents (d.o
  #3618403).** Acting-account mint now requires (1) file download access,
  (2) view access on every referencing host, (3) view access on the
  referencing *field* (so a field-level deny is not skipped), and (4) view
  access on each `getParentEntity()` ancestor when the usage host is a child
  (paragraph / inline). A gated file with no resolvable host is refused.
  Kernel coverage for a `user` host (own vs other) and for a field-view deny;
  unit coverage for the parent walker.

## [1.6.1] - 2026-08-03

### Changed
- **Friendlier response for a dead download link (#66).** A denied gated
  download (expired, spent, or tampered grant) now renders a plain, themeless
  403 on the download route instead of Drupal's active-theme access-denied
  page — which, for a signed-in staff member, was the full admin chrome and
  read as a fault rather than an expired link. Still a 403, still discloses no
  grant state, and a dead link is still never offered step-up. Implemented as
  a scoped exception subscriber, so the controller's deny contract and its
  security logging are unchanged.


## [1.6.0] - 2026-08-03

### Added

- **`step_up_login_url` accepts a site-relative path (#62 / d.o #3614675).**
  The assurance step-up login URL may now be a site-relative path with a single
  leading slash (for example `/oidc/step-up`) as well as an absolute http(s)
  URL, so a site that provides its own step-up initiator route can keep the
  setting environment-neutral in exported config. A relative target is
  same-origin by construction; network-path references (`//host`), backslashes,
  and control characters are rejected, and the query-supplied `login_url` stays
  ignored — the open-redirect defense is unchanged.
  `StepUpAuthorizeUrl::build()` appends `acr_values` (and a sanitized
  `return_to`) to a relative base exactly as it does to an absolute one.
- **Assurance: multiple trusted issuers (#60).** The `assurance` method now
  accepts a `trusted_issuers` list — each entry with its own `issuer`,
  `audience`, and `required_acr` — so one gated field can serve users from
  several IdPs. A presented token is matched to exactly one entry by its `iss`
  claim and only that entry's audience and acr apply: no cross-matching
  between entries, no laxer fallback when none matches, and an unknown issuer
  is denied without any discovery or JWKS network traffic. Duplicate issuers
  make the whole set invalid and every token is denied (fail closed), with the
  configuration error logged. The legacy single-issuer keys keep working
  forever as a one-entry list (no update hook); saving the field's settings
  form migrates them to the list shape. The field form now edits up to four
  trusted-issuer rows and validates them (duplicate, incomplete, non-http(s),
  or empty-acr entries are rejected before save).

### Changed

- **Clearing a managed assurance setting in the field form now actually clears
  it.** The assurance method's settings are rebuilt from the submitted form
  values on every save, so emptying a field (an issuer row, the step-up login
  URL, the introspection endpoint, …) removes the stored key. Previously an
  emptied value could leave the old stored value silently in effect.

- **CI: the attribution check is now the shared workflow.**
  `.github/workflows/attribution.yml` becomes a thin caller pinned to
  `Wilkes-Liberty/shared-ci@v1`, and the vendored `.github/scripts/` copies are
  removed. One implementation for every repository makes copy drift structurally
  impossible instead of merely detectable.

### Fixed

- **Step-up page validates the stored token shape (#53 / d.o #3614534).** A
  malformed access token (from either supported source,
  `window.fileGateAccessToken` or `sessionStorage.file_gate_access_token`) used
  to reach the `Authorization` header build, where a non-Latin-1 value makes
  `fetch` throw the cryptic `String contains non ISO-8859-1 code point`
  TypeError — and that raw message rendered on the page. The access token and
  the separate DPoP proof value (`window.fileGateDpopProof`) are now each
  checked against a compact-JWS shape regex before any bridge call: a mismatch
  shows an actionable message (sign in again, or clear the stored value) with
  the raw diagnostic in the console. The step-up error handler likewise stops
  surfacing raw exception internals in the UI and points to the browser console
  instead.

## [1.5.2] - 2026-08-02

### Fixed
- **Assurance token endpoints beside simple_oauth, correctly this time (#56 /
  d.o #3614535).** The 1.5.1 `_auth: ['cookie']` route pin turned out to be
  inert for this failure: global authentication providers (simple_oauth
  registers `global: TRUE`) authenticate at request priority 300 — before
  routing — so they 401 a foreign Bearer token before any route option is
  consulted. Verified by probing a live 1.5.1 site. A new `AuthorizationShield`
  http middleware now stashes the Bearer/DPoP `Authorization` value into a
  request attribute and removes the header on File Gate's own token endpoints
  (`/api/file-gate/download`, `/api/file-gate/assurance/bridge`) before any
  provider runs; handlers read the stash transparently. Clients keep standard
  `Authorization: Bearer`/`DPoP` wire semantics — no client changes. Basic
  (service-secret) credentials and all other routes, including the
  permission-gated WebAuthn registration endpoints, are untouched. Regression
  coverage is behavioral: shield unit tests in both directions plus a
  stashed-attribute redeem through the bridge and the direct download.

## [1.5.1] - 2026-08-02

### Fixed
- **Assurance bridge unreachable beside simple_oauth (#54 / d.o #3614535).** The
  bridge and WebAuthn assertion routes now pin `_auth: ['cookie']` so a global
  authentication provider that consumes `Authorization` (simple_oauth being the
  common case) can no longer reject the external IdP Bearer/DPoP token before
  the controller validates it. Without the pin, redemption on such sites always
  failed with simple_oauth's `access_denied` — and no File Gate log entry.

### Removed
- **`docs/PLAN.md`.** The programme plan was an internal working document — workstreams,
  scheduling and an index of internal ticket keys — that had ended up in the published
  tree. Roadmap and scheduling are tracked internally; the module's own documentation
  (`API.md`, `ADR.md`, `KEYCLOAK-UNIFIED-AUTH.md`, `assurance-redeem.md`) is unaffected.

## [1.5.0] - 2026-07-31

### Security
- **OTP redeem without query secrets (#43 / d.o #3614266).** Prefer
  `POST /api/file-gate/otp/session` then download with HttpOnly `FG_OTP` cookie.
  Query `email`/`otp` remains for backward compatibility.
- **Drupal SSO session bridge (#41 / d.o #3614264).** Same-origin step-up uses
  `openid_connect` session access token when present (still verifies acr/aud).
- **IdP step-up ACR helper (#42 / d.o #3614265).** Field-configured authorize URL
  can append `acr_values` (Keycloak) without open redirects.

### Added
- **Signed-URL grant inventory API (#44 / d.o #3614267).**
  `GET /api/file-gate/grants`, `POST /api/file-gate/grants/revoke-bulk`.
- **Commerce SKU-scoped entitlement (#45 / d.o #3614268).** Avoids loading every
  completed order for large accounts.
- **Pre-shared campaign token optional TTL / max uses (#46 / d.o #3614269).**

## [1.4.0] - 2026-07-31

### Security
- **Step-up open redirect closed (#40 / d.o #3614254).** Step-up HTML no longer
  honors query `login_url`. Only field `step_up_login_url` (absolute http(s)) is
  used; crafted query values are stripped from bridge/download hops.
- **OTP HMAC uses authenticated secrets (#39 / d.o #3614253).** Issue/redeem use
  the mint credential material (named or legacy) and store secret id `k`; dual-key
  previous materials accepted at redeem. Named-only deploys no longer hash with an
  empty legacy secret.
- **Download denial flood** (`download_flood_limit` / `window`) bounds abuse on
  `GET /api/file-gate/download`.
- **Token revoke field scope:** minted token rows store field + secret id; revoke
  fails closed when the revoking credential is not allowed for that field.
- **Dual-key secret rotation:** `$settings['file_gate.previous_secrets']` and
  `previous_download_secrets` keep outstanding grants valid during cutover. See
  `docs/SECRET_ROTATION.md`.

### Added
- **Optional audit_chain integration** (`file_gate.audit`, soft). Durable
  hash-chained events for mint/download/deny/revoke/otp. See `docs/AUDIT.md`.
- **Mint-time OIDC (A2)** — field `verify_oidc_at_mint` + `MintTimeOidcInterface`
  (#36 / d.o #3614249).
- **Forced identity mint** — global `require_acting_account` and per-field
  `require_identity_mint`.
- **Multi-field mint** — body `field` required when a file has multiple gated
  fields; redeem prefers strictest method when no pin.
- **Signed_url jti revoke** — `POST /api/file-gate/revoke` with `{"jti":"…"}`.
- **WebAuthn enrollment UI** — `/user/{user}/file-gate-webauthn` (#38 / d.o
  #3614251).
- **Authenticated method role allowlist** — optional `roles` on the method.
- **Manual E2E checklist** — `docs/E2E-ASSURANCE.md` (#37 / d.o #3614250).
- **Program plan** — `docs/PLAN.md` (goal, workstreams, ticket index).
- **IdP-first auth architecture** — `docs/KEYCLOAK-UNIFIED-AUTH.md` (Keycloak /
  enterprise: one hardware credential for SSO and assurance downloads).

## [1.3.0] - 2026-07-31

### Security
- **Assurance plain-link primary path (#33 / d.o #3612909).** For
  `verify_at: redeem`, a browser that opens the signed download URL without a
  live OIDC token is redirected (or given a 401 JSON challenge) to step-up.
  After POST `/api/file-gate/assurance/bridge` with a valid Bearer/DPoP token,
  a short-lived HttpOnly cookie (`FG_AB`) satisfies the assurance layer so the
  **same plain URL** streams the file. HMAC grant and `max_uses` still apply;
  bridge establish never burns a use. RFC 9470-style `WWW-Authenticate` for API
  clients. See `docs/assurance-redeem.md`.
- **Native WebAuthn RP mode (`verify_at: webauthn`) (#33 / d.o #3612909).** File
  Gate can verify a FIDO2 assertion for a registered authenticator (using
  `web-auth/webauthn-lib`), then set the same session bridge cookie for
  plain-link download. Registration endpoints for permitted users; assertion
  endpoints bound to the signed grant. Honest scope: resource-level RP, not a
  full-site AAL3 verifier.

## [1.2.0] - 2026-07-31

### Security
- **Scoped signing secrets (#30 / d.o #3614157).** Named mint credentials map to
  field storage allowlists so a front end that may mint whitepapers cannot mint
  an NDA. Config holds `secret_scopes` (id → field keys); values stay in
  `$settings['file_gate.secrets']`. Basic-auth username (or
  `X-File-Gate-Secret-Id`) selects the secret; minted URLs carry `k=<id>`.
  Scope is enforced at mint and redemption (narrowing revokes outstanding
  grants). Deleted secrets fail closed at redeem. Named secrets with a value
  but empty/missing scope grant nothing and ERROR on the status report. The
  legacy `download_secret` without `k=` remains whole-corpus for existing
  installs.
- **Optional identity-aware mint (#31 / d.o #3614158).** Mint body may include
  `account` (user UUID) or `uid`. When present, File Gate fails closed unless
  that account may download the file and view referencing host entities.
  Omitted for anonymous lead-capture flows.

### Added
- **Admin dashboard (#28 / d.o #3612910).** Settings page shows mints, deliveries,
  denials, auth failures, per-method and top-file tables from the `file_gate`
  dblog channel when Database Logging is enabled (table fallback; Charts not
  required).

## [1.1.0] - 2026-07-30

### Upgrading

**`drush config:import` will now fail on a site whose configuration marks a field as gated
while storing its files publicly.** That combination was previously accepted and silently
produced no gate at all, so an import that used to succeed may now stop — correctly. Fix it
by setting `settings.uri_scheme` to `private` in the exported field storage, or by removing
the `file_gate.gated` third-party setting from a field that is not meant to be gated.

Sites already in that state are reported on the status report after upgrading. Note that
changing a field to the private scheme does **not** move files already stored publicly:
they stay where they are, and stay readable, until they are re-uploaded or migrated.

### Added
- **A gated field can no longer claim protection it does not provide.** Gating only
  applies to the private file system — public files are served straight off disk and
  never reach Drupal, so `FileGateResolver::getGateForFile()` returns NULL and no gate
  runs.

  The field edit form already forced the private scheme when gating was enabled, but that
  is a *form* alter and a config-import-authoritative deploy never runs it. So
  `drush config:import` could install a field storage carrying `file_gate.gated: true`
  alongside `uri_scheme: public` — the configuration asserting the files are gated, the
  admin UI showing them as gated, and the files readable by anyone with the URL. Nothing
  errored, because nothing was broken: the gate simply never engaged.

  Two guards, because they cover different sites:

  - a config-import validator rejects the combination and names the field to fix. It
    rejects rather than silently rewriting `uri_scheme`, which would make the site
    disagree with its own exported configuration and oscillate on the next export;
  - `hook_requirements()` reports any site already in that state at ERROR, which the
    validator cannot reach.

  Note that changing an existing field to the private scheme does not move files already
  stored publicly — they stay readable until re-uploaded or migrated.

### Changed
- **The README states the mint trust boundary plainly.** It described the cryptography
  accurately but left an integrator to infer the most important property: **mint
  authorizes nothing.** It authenticates the caller with the shared secret and then mints
  whatever was asked for, with no entity or field access check, so the secret's blast
  radius is the entire gated corpus. That is a deliberate design — the gate decision is
  delegated to a trusted back end — but it means the secret must never be provisioned into
  a public web tier, which is now said in those words.

## [1.0.2] - 2026-07-30

### Changed
- **`composer.json` now declares `"php": ">=8.3"`.** It previously specified no PHP
  constraint at all, so the effective floor came only from whatever core happened to
  require — the supported surface was implied rather than stated, and a reader had
  to trace Drupal's own requirements to find it.

  8.3 is the real floor, and unlike the sibling modules it is set by this module's own
  code rather than by core: `GrantSignerInterface` declares typed class constants,
  which are PHP 8.3 syntax and a parse error below it, and `SharedSecretAuthTrait`
  declares constants in a trait, which needs 8.2. Drupal 11.4 requires `>=8.3.0`
  independently, so the two agree.

  This does not change which sites can install today: `^11.4 || ^12` already implies
  the same floor. What it changes is that the claim is stated where Composer and a
  human both read it, and it stops moving silently if core's floor moves or this
  module adopts newer syntax.

## [1.0.1] — 2026-07-30

### Added
- **A `phpstan.neon.dist`, and a PHPStan job in GitHub CI.** The module shipped neither, and
  the absence was not neutral: the drupalcode pipeline analysed it with the shared
  `gitlab_templates` default rather than the level and rule set every sibling module pins,
  and GitHub ran no static analysis at all. That is how ten `readonly` injected services
  stayed green through a stable release while being a fatal on PHP 8.3 (fixed below).

  The config matches the sibling modules — level 6, `bleedingEdge` — and the job runs on
  **PHP 8.3 rather than the newest available**, deliberately: the rule that caught the
  `readonly` defect only reports below 8.4, so analysing solely on the newest PHP would
  leave the supported floor the version least checked.

  Two scoped ignores, each with its reason and the condition for removing it. The mint and
  OTP controllers reach Media through `method_exists()` so the module never hard-depends on
  the Media module; PHPStan resolves the entity to the concrete class and calls the check
  redundant, but deleting it would remove a real guard. And `firebase/php-jwt` is optional
  (`suggest`, plus a `hook_requirements` check), so a consumer analysing without it
  installed should not be told their code is broken.

### Fixed
- **Thirteen type errors the new analysis surfaced**, none behavioural but several papering
  over a wrong assumption: `file_gate_file_download()` was untyped; two form handlers called
  `getEntity()` on `FormInterface`, which does not declare it, and then called
  `FieldConfig`/`FieldStorageConfig` methods on the `EntityInterface` that came back;
  `_file_gate_apply_field_gating()` demanded the concrete `FieldStorageConfig` while its
  only caller passes what `loadByName()` returns. The form handlers now narrow explicitly
  and return early if the object is not what they expect, which is a no-op on the form they
  are attached to and honest everywhere else.

- **`readonly` injected services made both settings forms fatal on PHP 8.3.** `SettingsForm`
  and `file_gate_form`'s `FileGateForm` declared their injected services `readonly`. Both
  extend `ConfigFormBase`/`FormBase`, which bring in `DependencySerializationTrait`, and on
  PHP below 8.4 that trait's `__wakeup()` cannot reinitialize a readonly property declared
  in a child class — it is out of the declaring scope. Drupal caches form objects and
  unserializes them when a form rebuilds, so the grant signer, gate-method manager and
  entity type manager came back unusable.

  PHP 8.3 is inside the supported range: this module declares `^11.4 || ^12`, and Drupal
  11.4's minimum PHP is 8.3. Ten properties across the two forms were affected.

  Nothing caught it because the module shipped no `phpstan.neon.dist`, so the drupalcode
  pipeline analysed it with the shared default config rather than the level and rule set
  the sibling modules use. That gap is closed in this same release (see Added).
  Confirmed by running PHPStan against the module with
  `phpVersion: 80300`: ten `dependencySerializationTraitProperty.unsupportedReadOnlyProperty`
  before, zero after. `menu_autopilot` 1.0.1 and `mcp_sentinel` fixed the same defect.

## [1.0.0] — 2026-07-23

### Security
- Delivery responses now always send `X-Content-Type-Options: nosniff`, and
  `inline` disposition is honoured only for a safe MIME allowlist (PDF, common
  images, plain text, common audio/video). A user-uploaded SVG or HTML file is
  always sent as an attachment, closing a stored-XSS vector when a site enabled
  inline delivery.
- Minted-token redemption and revocation are now serialized with a lock keyed on
  the token hash. A redemption can no longer resurrect a token that was revoked
  during the same instant, and a one-time (`max_uses = 1`) link can no longer be
  redeemed more than once by a concurrent burst.
- Assurance (DPoP): the proof is now bound to the specific access token via the
  RFC 9449 `ath` claim, so a proof captured for one token cannot be paired with
  another token bound to the same key.

### Fixed
- Signed grants are now bound to the file's entity UUID as well as its URI, so
  two managed files that reference the same `private://` path no longer share a
  signature. (Outstanding short-lived grants minted before this change are
  invalidated; the front end simply re-mints.)
- Minting a link whose absolute availability window has already closed now
  returns `410 Gone` instead of a `200` carrying an already-expired link.
- A download whose bytes are missing on disk now returns `404` without consuming
  a one-time link's single use.
- OTP: a failed e-mail delivery no longer spends the caller's per-(file, email)
  send-throttle slot.
- Assurance: rotate-tolerant JWKS handling — a token signed by a freshly rotated
  key triggers a single JWKS refetch instead of failing until the cache expires.
- Assurance: token verification now requires an `exp` claim (a token without one
  no longer verifies), refuses a non-HTTPS introspection endpoint (except an
  explicit loopback), and can pin the DPoP `htu` origin behind a TLS-terminating
  proxy via a new **DPoP htu origin override** field setting.

### Changed
- Documentation: the "fails closed" note now states precisely that the empty
  signing secret fails the `signed_url`/`token` methods closed; `authenticated`,
  `commerce`, and `form` enforce their own gate and do not use the secret.

### Added
- Continuous integration: drupal.org GitLab CI (`.gitlab-ci.yml`) plus a
  self-contained GitHub Actions workflow running PHPCS and the PHPUnit suite on
  Drupal 11.4 and 12, so the `^11.4 || ^12` support claim is verified, not just
  asserted.
- Test coverage for Media-entity gating, the `authenticated` method, the
  `nosniff`/inline hardening, the closed-availability `410`, the DPoP `ath`
  binding, and the missing-bytes one-time-use behaviour.

## [1.0.0-rc1] - 2026-07-14

### Added
- Initial 1.0 release line: the full set of gate methods, submodules, and
  endpoints below.
- `hook_file_download()` deny for `private://` files referenced by a **gated**
  field — a hard veto that overrides core's permissive private-file access
  (which grants anonymous download whenever the referencing published entity is
  viewable).
- Self-hosted signed delivery route (`GET /api/file-gate/download`) that streams
  the file after a gate method approves the request — never `/system/files`, so
  the private path is never disclosed and delivery does not depend on anonymous
  media-view access.
- Server-to-server mint endpoint (`POST /api/file-gate/mint`) with shared-secret
  (constant-time) authentication, flood limiting, and published-host enforcement.
- Server-to-server revoke endpoint (`POST /api/file-gate/revoke`, same
  shared-secret authentication as mint) that invalidates a minted `token` grant
  by deleting its stored hash — without rotating the site secret.
- Pluggable `GateMethod` plugin type (attribute-based) with five built-in
  methods: `signed_url` (HMAC), `authenticated`, `token` — a revocable per-grant
  token (a random token whose SHA-256 hash is stored and bound into the
  signature, revocable by deleting the hash) and/or a pre-shared campaign-token
  allowlist (static `?token=` links) — `referrer_lock`, a signed URL that is
  additionally only redeemable from an allowed origin/referrer (defense in depth,
  not authorization — the Referer/Origin header is spoofable), and `otp`, a
  single-use one-time passcode e-mailed to a self-identified address (issued at
  `POST /api/file-gate/otp`; TTL-limited, attempt-locked, stored only as a hash).
  Minted tokens support TTL, an availability window, and usage limits.
- **File Gate Assurance** submodule (`file_gate_assurance`) adding an `assurance`
  gate method: a signed URL whose delivery also requires a hardware-backed,
  phishing-resistant OIDC assurance level (PIV/CAC — HSPD-12 / FIPS 201 — or
  FIDO2/WebAuthn) proven at any standards-compliant IdP. Provider-agnostic (OIDC
  discovery + JWKS, algorithm pinned to the published keys), with opt-in DPoP
  (RFC 9449) sender-constraining and replay protection. Verifies live at
  redemption (Model B) or trusts a stepped-up mint caller (Model A); binds the
  asserted level (`aal`) into the signature. This is federation (NIST SP 800-63C,
  an *asserted* level), not an AAL3 verifier — a plain signed URL is a bearer
  capability unless DPoP-bound. Requires `firebase/php-jwt` (a suggested
  dependency of the parent module).
- **File Gate Form** submodule (`file_gate_form`) adding a coupled `form` gate
  method: Drupal renders a lightweight email / lead-capture form at
  `/file-gate/form/{file}` and grants the download on submission (a per-session
  grant in the private tempstore, TTL-limited). Spam-guarded (honeypot + per-IP
  rate limit); a `LeadCapturedEvent` lets sites persist submissions into Contact,
  Webform, or a CRM without File Gate storing PII. The coupling is isolated in
  this optional submodule so the headless path pulls in no form assumptions.
- **File Gate Commerce** submodule (`file_gate_commerce`) adding a `commerce`
  gate method: deliver only to a buyer / licensee. A live-decision method that
  re-checks entitlement on every download (so expiry/revocation take effect
  immediately), delegating to a swappable `EntitlementCheckerInterface`. The
  bundled checker grants on a completed Drupal Commerce order matching a
  configured SKU; override the `file_gate_commerce.entitlement_checker` service
  for licences or an external entitlement API. Access gating, not DRM.
- A `SignedUrl` claim-binding seam (`signedClaimKeys()` / `extraMintClaims()`)
  so gate methods can extend it and bind additional signed claims.
- Per-method settings forms: gate methods expose `fieldSettingsForm()` /
  `fieldSettingsSubmit()` and the field edit form renders the selected method's
  own options inline — every built-in method (signed_url, token, referrer_lock,
  otp, form, commerce, assurance) is now configurable in the UI, not only in
  exported YAML.
- `ContextualMintInterface` — an optional interface letting a gate method receive
  the mint request (e.g. to bind a caller-asserted subject); the mint controller
  feature-detects it, so `mint()` stays backward compatible.
- Assurance enhancements: **per-user binding** (the mint request may assert a
  `subject`; its hash is bound and the redeemed token's `sub` must match), an
  opt-in **RFC 7662 introspection** live-revocation check (client secret injected
  from the environment, never stored in field config), and an **edge-mTLS
  (`client_cert`) mode** that trusts a validated PIV client-certificate subject
  passed by an mTLS-terminating reverse proxy (the proxy + Federal PKI is the
  verifier).
- Target-agnostic `GrantSigner` (HMAC-SHA256 over the resource id plus canonical
  claims; constant-time comparison; fails closed with no secret).
- Per-field gating via field-storage third-party settings, plus a field edit
  form control (a "Gate access to these files" toggle and a gate-method picker)
  that forces and locks the private file system when gating is enabled, and an
  admin menu link under Configuration → Media.
- Expiry and usage controls for `signed_url`: per-field TTL, an absolute
  availability window (`available_until`), and usage limits (`max_uses`, where
  `1` yields a one-time link), all bound into the signature.
- Dedicated `file_gate` logger channel for security events (denied downloads,
  failed mint authentication, fail-closed refusals) and usage events (mints,
  deliveries).
- Admin settings page (`/admin/config/media/file-gate`) reporting the secret
  status, global defaults, available gate methods, and a gated-fields overview
  linking to each field's settings.
- `administer file gate` and `bypass file gate` permissions.
- Kernel test coverage of the deny hook, signed delivery, mint endpoint, the
  signer, and usage-limited (one-time) links; the `token` method (minted,
  revoked, expired, tampered, one-time, unlimited, and pre-shared paths); the
  revoke endpoint; the field-gating persistence helper; the `referrer_lock`
  method (allowed/disallowed origin, Origin vs Referer, default-port
  normalization, missing-header policy, empty-allowlist fail-closed, signature
  still enforced, and origin-checked-before-usage-consumed); and the `assurance`
  method (valid/insufficient-acr/wrong-audience/wrong-issuer/expired/forged-key
  tokens, aal-tamper, advisory amr, asserted mode, and DPoP grant / missing
  proof / thumbprint mismatch / wrong-htu / replay); the `otp` method
  (request-then-redeem via the mail collector, single use, wrong code, attempt
  lockout, endpoint guards, send throttle, and mint-not-supported); and the
  `form` method (submit-grants-download, no-submission-denied, expired grant,
  honeypot rejection, live-decision mint, and the settings form); and the
  `commerce` method (entitled-grants / not-entitled-denied via a fake checker,
  no-SKU fail-closed, the bundled checker's fail-closed paths without Commerce
  and for anonymous, live-decision mint, and the settings form); and the signer's
  canonicalisation injectivity (a folded claim cannot be dropped) and the
  `client_cert` fail-closed-without-allowlist path.

### Fixed
- The mint response `ttl` now reflects the grant's real remaining lifetime
  (derived from the minted expiry), not the global default — accurate when a
  field configures its own TTL or availability window.
- `config/schema/file_gate.schema.yml` now declares `introspection_client_secret`
  (env-injected, like `download_secret`) so config validation covers it.
- The lead-capture form's honeypot field is no longer named `url` (which browser
  and password-manager autofill could populate and falsely trip); it uses a
  non-autofill name.

### Security
- The grant signer's claim canonicalisation is now injective — each key and value
  is `rawurlencode()`d before signing — closing a claim-folding bypass. A holder
  of one legitimately minted URL could previously fold a signed claim into an
  adjacent value and drop it (dropping `max` to defeat a one-time / usage-capped
  link, or the assurance subject hash `sh` to defeat per-user binding) while
  keeping a valid HMAC. **Signed URLs minted before this change must be re-minted**
  (the signature format changed). Regression-tested.
- The assurance `client_cert` (edge-mTLS) mode now fails closed without an
  explicit certificate-subject allowlist. The trusted proxy header is spoofable
  off-proxy, so "accept any validated subject" is no longer permitted; a subject
  allowlist is required.
