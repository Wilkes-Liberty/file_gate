# File Gate API reference

## HTTP endpoints

### `POST /api/file-gate/mint`

Mints a short-lived signed download URL. **Server-to-server only** — the caller
must present the shared secret; never call this from a browser.

**Authentication.** Constant-time comparison of:

- **Legacy:** Basic password or `X-File-Gate-Secret` matching
  `download_secret` (username ignored if it is not a configured named id).
- **Named:** Basic **username = secret id**, password = value; or
  `X-File-Gate-Secret-Id` + `X-File-Gate-Secret`. Scope is the field storage
  allowlist for that id (`secret_scopes`).

**Request body** (JSON) — exactly one of:

| Field | Type | Notes |
|---|---|---|
| `media` | string | A media entity UUID (requires the Media module). Its source file is used; the media must be published. |
| `file` | string | A managed file UUID (media-agnostic). |
| `subject` | string | Optional. Caller-asserted subject (assurance binds `sh=`). With A2, may be filled from the verified token `sub`. |
| `account` | string | Optional (required when global `require_acting_account` or field `require_identity_mint`). Acting user UUID. Mint fails closed unless that user may download the file, view every referencing host (including a user entity), view the referencing field, and view nested parents (`getParentEntity()`). A file with no resolvable host is refused. Prefer over `uid`. |
| `uid` | int | Optional. Acting user id (same check as `account`). |
| `field` | string | Field storage id (`entity_type.field_name`). **Required** when the file is gated by more than one field; selects which gate method/settings apply. |

For **assurance A2** (`verify_oidc_at_mint`): also send `Authorization: Bearer|DPoP` with a token whose `aud` is the field audience (token exchange / IdP mapper).

**Responses:**

| Status | Meaning |
|---|---|
| `200` | `{ "path": "/api/file-gate/download?…", "expires": <unix-ts|null>, "ttl": <int>, "field", "method" }`. `path` is root-relative — prepend your public origin. Named secrets add `k=<id>` to the query. |
| `400` | Invalid JSON, neither `file` nor `media`, a method that does not support minted URLs, or a file gated by several fields the secret may mint with no `field` given. The `fields` list in that answer contains only the fields this secret may mint. A named secret that may mint exactly one of them needs no `field`. |
| `401` | Missing or wrong secret (or missing A2 token when required). |
| `403` | Identity or A2 acr/token check failed. |
| `404` | Unknown file/media, or a named secret whose field scope does not cover the file. The two are deliberately indistinguishable; the scope refusal is logged and audited as `mint_denied`. |
| `409` | The host media is unpublished. A named secret whose scope does not cover the media's file gets `404` instead. |
| `422` | The file is not gated, or the media has no file. |
| `429` | Rate limited (per client IP). |
| `503` | No signing secret is configured, or `audit_require_keyed` is on and the keyed audit append failed (generic body). |

### `GET /api/file-gate/download`

Redeemed by the visitor's browser. Query parameters:

| Param | Notes |
|---|---|
| `f` | The file UUID (required). |
| `exp` | Grant expiry, Unix time (from the mint response). |
| `sig` | HMAC signature. |
| `k` | Opaque secret id for named credentials (key selection only; not an HMAC claim). Absent = legacy site secret. |
| `token` | Present for the `token` method: the plaintext token. A minted link also carries `exp`/`sig`; a pre-shared campaign link carries only `token`. |
| `jti`, `max` | Present only for usage-limited grants (one-time / N-use links). |
| `fld` | Signed field storage id (`entity_type.field_name`). Bound at mint so unlimited grants (no jti inventory) pin field scope and gate settings at redeem. Tampering fails the HMAC. An unsigned JSON body `field`, or a `token` query, does not override it. |
| `nbf` | Present only when a not-before window was set. |

**Responses:** `200` streams the file (`Cache-Control: private, no-store`; a
`Content-Disposition` of attachment or inline per the field/global setting);
`403` when the grant is missing, expired, tampered, not yet valid, or spent;
`404` when the file is unknown or not gated; `503` when
`audit_require_keyed` is on and the signed audit write failed (generic
body, no file bytes).

The `referrer_lock` method carries the same `exp`/`sig` as `signed_url` and adds
no query parameter — it reads the request's `Origin` header (falling back to the
origin of `Referer`) and denies (`403`) when it is not in the field allowlist.

The `assurance` method (File Gate Assurance submodule): **primary path is plain
link** — open the signed URL, complete step-up (OIDC or WebAuthn), receive
HttpOnly bridge cookie `FG_AB`, re-GET the same URL. See
`docs/assurance-redeem.md`. API clients may still use `Authorization: Bearer|DPoP`
on the bridge POST. Do not put `login_url` in the step-up query; configure
**Step-up login URL** on the field only.

The `otp` method redeems with a short-lived HttpOnly cookie `FG_OTP` set by
`POST /api/file-gate/otp/session`. The passcode is accepted only in that POST
body (then the session cookie). Query parameters `email` and `otp` are
rejected so the secret cannot land in access logs, Referer, or browser
history. A query-string `otp` on the session POST is `400`. OTP HMAC uses
the **authenticated mint secret** (named or legacy).

### `POST /api/file-gate/otp/session`

Browser-facing OTP exchange (no mint secret). Body:

```json
{"file":"<uuid>","email":"user@example.com","otp":"123456"}
```

Optional `"field"` (`entity_type.field_name`) pins the OTP gate when the
file is referenced by more than one gated field.

```json
{"file":"<uuid>","email":"user@example.com","otp":"123456","field":"node.field_whitepaper"}
```

On success: sets `FG_OTP` (HttpOnly, path `/api/file-gate`) and returns
`{"ok":true,"path":"/api/file-gate/download?f=…"}`. Then `GET` the download URL
**without** `email`/`otp` query parameters. A query-string `otp` is `400`;
only the JSON body is a credential.

### `GET /api/file-gate/grants`

Server-to-server inventory of outstanding usage-limited signed_url grants
(shared-secret auth). Query:

| Param | Notes |
|-------|--------|
| `field` | Required. `entity_type.field_name` (must be allowed for the secret). |
| `sh` | Optional subject hash filter. |

Response: `{"field","count","grants":[{jti,f,field,exp,max,sh,k,created},…]}`.

### `POST /api/file-gate/grants/revoke-bulk`

Server-to-server. Body examples:

```json
{"field":"node.field_nda","jtis":["abc…"]}
{"field":"node.field_nda","all":true}
```

Marks listed jtis spent (same as single jti revoke) for grants in inventory for
that field and secret scope. An optional `"ttl"` (seconds) follows the same rule
as single jti revoke: each mark lasts until that grant's own expiry plus one
hour, so a shorter `ttl` is raised and a longer one is kept.

### `POST /api/file-gate/revoke`

Revokes one minted grant. **Server-to-server only** — same shared-secret
authentication as mint (Basic-auth password or `X-File-Gate-Secret` header,
constant-time). Does not rotate the site secret (which would break every other
live link).

Pre-shared campaign tokens are revoked by removing their hash from the field's
`tokens` configuration, not through this endpoint.

**Request body** (JSON) — exactly one of:

| Body | Effect |
|------|--------|
| `{"token":"<plaintext>"}` | Deletes a minted `token`-method row (field-scoped when the stored field is known). |
| `{"jti":"<jti>","ttl":86400}` | Marks a signed_url usage jti fully spent and drops it from inventory (optional ttl seconds; default 30 days). The mark always lasts until the grant's own expiry plus one hour: a shorter `ttl` is raised, a longer one is kept. The authenticated secret must be allowed for the grant's stored `field`; a named secret must also match stored `k`. Missing inventory meta is `404` (the jti is not confirmed and is not spent). |

**Responses:**

| Status | Meaning |
|---|---|
| `204` | Revoked. |
| `400` | Invalid JSON, or neither `token` nor a non-empty `jti` supplied. |
| `401` | Missing or wrong secret. |
| `404` | Unknown token or jti, already expired/revoked, or inventory meta gone. A grant outside the secret's field or `k` scope gets the same answer; that refusal is audited as `revoke_denied`. |
| `429` | Rate limited (per client IP). |
| `503` | No signing secret is configured — the module is failing closed. Token path also returns 503 when the row is momentarily locked by a concurrent redemption. |

### `POST /api/file-gate/otp`

Issues a one-time passcode for an `otp`-gated file. **Server-to-server only** —
same shared-secret authentication as mint. Generates a code bound to (file,
email), stores its hash (TTL-limited, attempt-capped), and emails it via the
site mail transport. Rate-limited per IP and per (file, email).

**Request body** (JSON):

| Field | Type | Notes |
|---|---|---|
| `file` / `media` | string | The file or media UUID (exactly one). |
| `email` | string | The recipient address the code is bound to. |
| `field` | string | Optional. Field storage id (`entity_type.field_name`). Pins the OTP gate when the file sits on more than one gated field. |

**Responses:** `204` (a code was sent), `400` (bad JSON / invalid email / no
file), `401` (bad/absent secret), `404` (unknown file/media, or a named secret
whose field scope does not cover the file; that refusal is audited as
`otp_denied`), `409` (media unpublished), `422` (file is not OTP-gated), `429`
(rate limited), `503` (no secret configured).

The session endpoint (`POST /api/file-gate/otp/session`) takes no shared
secret, so it gives one answer for every refusal: `403` with the same body for
an unknown file, a file that is not OTP-gated and a wrong or expired passcode.
Malformed input is still `400`.

## The grant signature

```
sig = HMAC-SHA256(normalized_file_uri . "|" . canonical(claims), secret)
canonical(claims) = claims sorted by key, rendered "key=value" and joined by "&"
```

`claims` always contains `exp`; optionally `nbf`, `fld` (mint-resolved field),
and (`jti`, `max`) for usage limits. Because every claim is part of the signed
payload, a client cannot alter the file, the expiry, the field pin, or the
usage cap without invalidating the signature.

## Field configuration (third-party settings)

Stored on the **field storage** config under
`third_party_settings.file_gate`:

```yaml
third_party_settings:
  file_gate:
    gated: true
    method: signed_url
    method_settings:
      ttl: 300            # optional; seconds; overrides the global default
      available_until: 0  # optional; absolute Unix timestamp cap
      max_uses: 1         # optional; 1 = one-time link
```

Edit these on the field's settings page — enable *Gate access to these files*,
pick a method, and the selected method's own settings form appears inline (each
method implements `fieldSettingsForm()`); or set `method_settings` directly in
exported YAML. The `token` method also accepts a `tokens` list under
`method_settings` — an array of **SHA-256 hashes** (never plaintext) of
pre-shared campaign tokens:

```yaml
third_party_settings:
  file_gate:
    gated: true
    method: token
    method_settings:
      max_uses: 0         # optional; minted tokens (0 = unlimited)
      tokens:             # optional; SHA-256 hashes of pre-shared tokens
        - '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08'
```

The `referrer_lock` method extends `signed_url` (so it takes the same `ttl` /
`available_until` / `max_uses`) and adds an origin allowlist. It is hardening,
not authorization — the `Origin` / `Referer` header is spoofable:

```yaml
third_party_settings:
  file_gate:
    gated: true
    method: referrer_lock
    method_settings:
      allowed_origins:              # required; empty ⇒ deny all (fail closed)
        - 'https://app.example.com'
      on_missing_referrer: 'deny'   # optional; 'deny' (default) or 'allow' when no parseable Origin/Referer is available
```

The `otp` method (core) emails a one-time passcode; its `method_settings`:

```yaml
third_party_settings:
  file_gate:
    gated: true
    method: otp
    method_settings:
      ttl: 600            # optional; code lifetime in seconds (default 600)
      max_attempts: 5     # optional; wrong tries before lockout (default 5)
      code_length: 6      # optional; number of digits (default 6; 4–10)
```

The `form`, `commerce`, and `assurance` methods ship in optional submodules;
their `method_settings` keys are documented in each submodule's README
([`file_gate_form`](../modules/file_gate_form/README.md),
[`file_gate_commerce`](../modules/file_gate_commerce/README.md),
[`file_gate_assurance`](../modules/file_gate_assurance/README.md)).

## Plugin API — `GateMethod`

Implement `\Drupal\file_gate\GateMethodInterface` (extend `GateMethodBase`) and
tag the class with the `#[GateMethod(id, label, description)]` attribute in
`src/Plugin/GateMethod`.

| Method | Contract |
|---|---|
| `grants(FileInterface $file, Request $request): bool` | Decide, at delivery time, whether the request may receive the file. **Must fail closed.** |
| `mint(FileInterface $file): ?array` | Pre-issue a grant: return query params to append to the download URL (e.g. `['exp' => …, 'sig' => …]`), or `NULL` if the method decides access live (no minted URL). |
| `fieldSettingsForm(array $settings): array` | Return a Form API array of the method's per-field options (rendered inline on the field edit form), or `[]` for a method with no settings. |
| `fieldSettingsSubmit(array $values): array` | Normalise the submitted values into the `method_settings` to persist (cast types, split textareas, drop empties). |

The plugin's per-field `method_settings` are available as `$this->configuration`.

**Optional: `ContextualMintInterface`.** A method that needs the mint *request*
itself — e.g. to bind a caller-asserted subject — implements
`\Drupal\file_gate\ContextualMintInterface::mintWithContext(FileInterface $file, Request $request): ?array`.
The mint controller feature-detects it and calls `mintWithContext()` in place of
`mint()`, so `mint()` stays backward compatible. (This is how the `assurance`
method reads the `subject` from the mint body for per-user binding.)

## Services

| Service | Purpose |
|---|---|
| `file_gate.grant_signer` | `GrantSignerInterface` — sign/validate HMAC grants (target-agnostic). |
| `file_gate.resolver` | `FileGateResolver` — map a file to its gate config (method + settings) via the referencing field. |
| `plugin.manager.file_gate.gate_method` | The gate-method plugin manager. |
| `logger.channel.file_gate` | The module's logger channel. |

## Transactional grant participation

The integration is opt-in for each field storage. Define trusted settings
and register a service named `file_gate.grant_participant` implementing
`Drupal\file_gate\GrantParticipantInterface`.

```php
$settings['file_gate.transactional_grant_fields'] = [
  'media.field_private_document' => [
    'class' => 'document_service',
    'method' => 'assurance',
  ],
];
```

The class selects a named File Gate signing credential already authorized
for the field. The method must match the field's gate configuration exactly.
`signed_url` and `assurance` are supported by this interface. The
file must resolve to a single gated field and the grant must have a positive
use cap. Existing host, identity, assurance, and named-secret checks still
apply. For `signed_url`, a class string can replace the class-and-method map.

The participant receives the verified JTI, file UUID, field, named class,
method, original expiry and use cap. It holds its authority writer lock
before acquiring the resource writer lock and calls the supplied effect once
while both are held. File Gate takes its native JTI lock inside that effect.
The participant must hold both writer locks until the database root ends.
File Gate starts the native root before calling the participant and commits
it only after the participant finishes. For an existing host root, File Gate
opens and manages a savepoint. The participant joins its supplied transaction
scope, runs the effect, and completes any host writes before returning. An
effect exception must propagate.

Hosts that already own a root transaction can use
`file_gate.grant_inventory->revokeScoped($grant)` during an authority
change. The participant reuses the existing authority writer scope. File Gate
writes and verifies a kill through the original expiry plus
`GrantInventory::KILL_MARGIN` before returning to the caller. The state
remains provisional until the enclosing caller commits. Roll back the root
if the revoke fails.

- `scopedGrants($field)` inspects live primary metadata for the entire field.
  Supply a file UUID as a second argument to narrow the inspection. Optional
  matching-grant and primary-row limits refuse the operation on overflow.
- `scopedState($grant)` reports primary metadata presence, usage count and
  verified kill coverage. Keep the host writer fence held when deciding
  across multiple reads. An absent row cannot verify revocation.
- These methods return grant coordinates and state. They do not accept or
  return a signature, bearer URL, or subject binding.

The participating paths keep enrolled state in File Gate's own tables on the
default database connection, and require Drupal's per-grant database lock on
that connection. File Gate creates the tables on install and in update
`file_gate_update_10003`. Create `semaphore` before operating. On MySQL, the
enrolled tables, `semaphore` and `key_value_expire` must use InnoDB.
Alternative backends and mixed writer versions need separate qualification.

### Enrolled grant tables

Enrolled and previously enrolled fields store their grant state in four
tables. Only File Gate writes them. Ordinary fields keep using core's
`key_value_expire` table.

| Table | Key | Holds |
|---|---|---|
| `file_gate_enrolled_grant` | `jti` | Primary grant record: field, file UUID, named class, method, signed expiry, use cap, `expire` |
| `file_gate_enrolled_use` | `jti` | Use counter; `PHP_INT_MAX` marks a killed grant; `expire` |
| `file_gate_enrolled_kill` | `jti` | Kill horizon (`expires_at`) and the grant coordinates it covers |
| `file_gate_enrolled_field` | `field` | Durable protection marker: named class and method |

To prove that no other database writer can undo a revoke, protect these
tables at the database level. Grant writes on them only to the database
role Drupal uses, and add a guard (a trigger, rule or audit) that enforces
what File Gate already enforces in code:

- `file_gate_enrolled_use.uses` never decreases for a row.
- `file_gate_enrolled_kill.expires_at` never decreases while it is in the
  future, and a kill row is never deleted before `expires_at`.
- A `file_gate_enrolled_use` row with `uses = PHP_INT_MAX` is never deleted
  before its `expire`.
- A `file_gate_enrolled_field` row is never deleted or changed while the
  module is installed. Only uninstall drops the table.
- `file_gate_enrolled_grant` rows may be deleted. Revoke writes the kill
  first, and absence of a record never proves revocation.

Cron deletes rows whose `expire` (or `expires_at`) has passed, in batches of
1,000 per table. A counter or kill always outlives the signed expiry of the
grant it covers, so a guard can allow deletes where that column is in the
past. Markers never expire.

Consume and revoke stay atomic across concurrent requests. Each counter write
is a conditional `UPDATE` that only applies when the row still holds the
value read under the grant lock, so two requests cannot spend the same use.

#### Upgrading

`file_gate_update_10003` creates the tables, then moves the key/value rows of
every protected field (marker, primary records, counters and typed kill
marks) into them in one transaction. It verifies each copy against its
source before deleting the source. It refuses and rolls back when:

- a destination row already exists and disagrees with its source;
- a source row is malformed;
- an enrolled record or typed kill mark has no protected field.

A refused update leaves the key/value rows unchanged and the update pending.
Inspect the reported rows, resolve the conflict, and run `drush updb` again.
A rerun only moves what is left. Until the update succeeds, enrolled
operations fail closed, and ordinary fields work as before.

A field enrolled in settings that has never completed an enrolled operation
has no marker yet. Its earlier grants stay in the key/value store and are
moved, in the same transaction, by the first operation that writes the
marker. Ordinary counters and revokes in `key_value_expire` stay where they
are and can only add uses to an enrolled grant.

Rolling back to an earlier File Gate release after the update leaves enrolled
state in tables that release does not read. Restore the database backup taken
before the update instead. Keep the enrollment settings in place.
All workers that can reach an enrolled field must run the same participation
contract before the host relies on its writer fence. Coordinate enrollment
and removal with the authority writer. At activation, call
`file_gate.grant_inventory->protectField($field)` inside the host's native
enrollment transaction so protection is durable before the first mint.
Successful enrolled operations also persist the exact class and method in the
marker. Removing settings
from a protected field disables mint and redemption. A protected file with
no qualified gate also rejects raw private downloads, including for accounts
with the general bypass permission. Existing credentials remain listed and
available for cleanup revocation. Cleanup writes a typed native kill for the
stored field and credential class. Its state reports `coordinatedKill` as
false because the host did not participate. A repeat through the restored
host can verify and renew the kill in its own transaction.

A previously issued usage-limited grant can continue with its original
signature, expiry and cap. Its primary record must match and the participant
must independently prove its issuance provenance before redeeming it.
`ScopedGrant::gateMethod` is NULL for these grants. Historical credentials
without primary records require separate coverage before an authority change.
