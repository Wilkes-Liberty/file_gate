<?php

declare(strict_types=1);

namespace Drupal\file_gate\Service;

use Drupal\Component\Datetime\TimeInterface;
use Drupal\Core\KeyValueStore\KeyValueExpirableFactoryInterface;
use Drupal\Core\KeyValueStore\KeyValueStoreExpirableInterface;
use Drupal\Core\Lock\LockBackendInterface;
use Drupal\file_gate\Exception\GrantParticipationException;
use Drupal\file_gate\GrantLockTrait;
use Drupal\file_gate\GrantRevokeLockException;
use Drupal\file_gate\ScopedGrant;
use Drupal\file_gate\ScopedGrantState;

/**
 * Stores usage-limited signed grant state and operator inventory.
 *
 * Ordinary fields keep primary metadata per JTI in the expirable key/value
 * store, with a secondary per-field index. Enrolled and previously enrolled
 * fields keep primary records, counters, kill horizons and their protection
 * marker in File Gate's own tables; see EnrolledGrantStore. Inventory does
 * not replace HMAC validation.
 */
final class GrantInventory {

  use GrantLockTrait;

  public const META_COLLECTION = 'file_gate_grant_meta';

  public const FIELD_INDEX_COLLECTION = 'file_gate_grant_field_index';

  /**
   * Fields that have used primary inventory, including after unenrollment.
   */
  public const PRIMARY_FIELDS_COLLECTION = 'file_gate_grant_primary_fields';

  /**
   * Usage-counter / revoke kill-mark collection (same store SignedUrl reads).
   */
  public const REDEMPTION_COLLECTION = 'file_gate_redemptions';

  /**
   * Lock name prefix shared with SignedUrl::consumeUse().
   */
  public const REDEMPTION_LOCK_PREFIX = 'file_gate_redemption:';

  /**
   * When each kill mark ends, keyed by jti.
   *
   * The expirable store cannot be asked when a row expires, and revoke deletes
   * the inventory row that held the grant's expiry. Without this record a
   * second revoke of the same jti would have nothing to measure against and
   * could replace a long mark with a short one.
   */
  public const KILL_EXPIRY_COLLECTION = 'file_gate_kill_expiry';

  /**
   * Default TTL for a revoke kill mark, in seconds.
   *
   * Single-jti revoke used 86400; bulk used 86400 * 30. The longer window is
   * the safer pin: a kill mark that expires while the HMAC is still valid
   * would resurrect the grant. It is a default, not a ceiling: killTtl() keeps
   * the mark of a recorded grant past that grant's own expiry.
   */
  public const DEFAULT_KILL_TTL = 86400 * 30;

  /**
   * Seconds a kill mark is kept past the grant's own expiry.
   *
   * The mark and the signature are judged against the request time of whichever
   * request is in flight, on whichever web head serves it. The margin covers
   * clock differences between heads and a request that started before the
   * expiry and redeems after it.
   */
  public const KILL_MARGIN = 3600;

  /**
   * Floor applied to an explicit kill-mark TTL.
   */
  public const MIN_KILL_TTL = 60;

  public function __construct(
    private readonly KeyValueExpirableFactoryInterface $keyValueExpirableFactory,
    private readonly TimeInterface $time,
    protected readonly LockBackendInterface $lock,
    private readonly ?GrantParticipation $participation = NULL,
  ) {}

  /**
   * The lock name consumeUse and revokeJti must share for one jti.
   */
  public static function redemptionLockName(string $jti): string {
    return self::REDEMPTION_LOCK_PREFIX . $jti;
  }

  /**
   * Records a newly minted usage-limited grant.
   *
   * @param string $jti
   *   Grant jti claim value.
   * @param string $file_uuid
   *   File UUID.
   * @param string $field
   *   Field storage key (entity_type.field_name).
   * @param int $exp
   *   Unix expiry timestamp.
   * @param string|null $secret_id
   *   Named secret id or NULL.
   * @param int $max
   *   Maximum redemptions.
   * @param string $subject_hash
   *   Optional sh claim (empty if unbound).
   */
  public function record(
    string $jti,
    string $file_uuid,
    string $field,
    int $exp,
    ?string $secret_id,
    int $max,
    string $subject_hash = '',
  ): void {
    if ($jti === '' || $field === '') {
      return;
    }
    if ($this->participation?->protectsField($field)) {
      throw new GrantParticipationException('This field requires scoped minting.');
    }
    $grant = new ScopedGrant($jti, $file_uuid, $field, $secret_id, $exp, $max);
    $this->writeMetadata($grant, $subject_hash);

    $now = $this->time->getRequestTime();
    $ttl = max(1, $exp - $now);
    $index = $this->fieldIndexStore()->get($field, []);
    if (!is_array($index)) {
      $index = [];
    }
    $index[$jti] = $exp;
    // Drop expired index entries opportunistically.
    foreach ($index as $id => $iexp) {
      if ((int) $iexp <= $now) {
        unset($index[$id]);
      }
    }
    $this->fieldIndexStore()->setWithExpire($field, $index, max($ttl, 86400));
  }

  /**
   * Lists non-expired grants for a field (optionally filtered by secret scope).
   *
   * @param string $field
   *   Field storage key.
   * @param string|null $secret_id
   *   When non-null, only rows with matching k (callers enforce allowsField).
   * @param string $subject_hash
   *   When non-empty, only matching sh.
   *
   * @return list<array<string, mixed>>
   *   Public-safe rows (no secrets).
   */
  public function listForField(string $field, ?string $secret_id = NULL, string $subject_hash = ''): array {
    $now = $this->time->getRequestTime();
    if ($this->usesPrimaryInventory($field)) {
      $this->participation->assertNativeStorage();
      $rows = array_map(static fn (array $row): mixed => $row['value'], $this->primaryRows($field));
    }
    else {
      $index = $this->fieldIndexStore()->get($field, []);
      if (!is_array($index)) {
        return [];
      }
      $rows = [];
      foreach (array_keys($index) as $jti) {
        $rows[$jti] = $this->metaStore()->get((string) $jti);
      }
    }
    $out = [];
    foreach ($rows as $jti => $meta) {
      $jti = (string) $jti;
      if (!is_array($meta)) {
        continue;
      }
      if ((int) ($meta['exp'] ?? 0) <= $now) {
        continue;
      }
      if ($subject_hash !== '' && (string) ($meta['sh'] ?? '') !== $subject_hash) {
        continue;
      }
      // When filtering by named secret, skip other tenants' rows.
      if ($secret_id !== NULL) {
        $row_k = $meta['k'] ?? NULL;
        $row_k = (is_string($row_k) && $row_k !== '') ? $row_k : NULL;
        if ($row_k !== $secret_id) {
          continue;
        }
      }
      $out[] = [
        'jti' => (string) ($meta['jti'] ?? $jti),
        'f' => (string) ($meta['f'] ?? ''),
        'field' => (string) ($meta['field'] ?? $field),
        'exp' => (int) ($meta['exp'] ?? 0),
        'max' => (int) ($meta['max'] ?? 0),
        'sh' => (string) ($meta['sh'] ?? ''),
        'k' => isset($meta['k']) && is_string($meta['k']) && $meta['k'] !== '' ? $meta['k'] : NULL,
        'created' => (int) ($meta['created'] ?? 0),
      ];
    }
    return $out;
  }

  /**
   * Returns inventory metadata for a jti, or NULL when unknown.
   *
   * Used by single-jti revoke to enforce field / k scope before spend.
   *
   * @param string $jti
   *   Grant jti claim value.
   *
   * @return array<string, mixed>|null
   *   Stored row (jti, f, field, exp, k, max, sh, created), or NULL.
   */
  public function meta(string $jti): ?array {
    if ($jti === '') {
      return NULL;
    }
    $store = $this->participation?->store();
    if ($store !== NULL && $store->tablesExist()) {
      $row = $store->primary($jti);
      if ($row !== NULL) {
        return $row['value'];
      }
    }
    $meta = $this->metaStore()->get($jti);
    return is_array($meta) ? $meta : NULL;
  }

  /**
   * Returns the highest recorded use count for a jti.
   *
   * Reads both the key/value counter and, once the update has created them,
   * the File Gate counter of an enrolled grant. A kill reads as PHP_INT_MAX.
   * This is a soft check only; redemption decides under the grant lock.
   */
  public function redemptions(string $jti): int {
    if ($jti === '') {
      return 0;
    }
    $uses = (int) $this->redemptionStore()->get($jti, 0);
    $store = $this->participation?->store();
    if ($store !== NULL && $store->tablesExist()) {
      $uses = max($uses, $store->counter($jti)['value'] ?? 0);
    }
    return $uses;
  }

  /**
   * Marks a jti fully spent and drops it from inventory.
   *
   * Writes PHP_INT_MAX to the redemption counter so any positive max_uses
   * fails, then forget()s the operator list row. Used by both
   * POST /api/file-gate/revoke {jti} and bulk revoke.
   *
   * @param string $jti
   *   Grant jti claim value.
   * @param string $field
   *   Field storage key when known; empty lets forget() read it from meta.
   * @param int|null $ttl
   *   Kill-mark TTL in seconds, or NULL for DEFAULT_KILL_TTL. It can lengthen
   *   the mark. It cannot shorten it below the recorded grant's remaining life
   *   plus KILL_MARGIN; see killTtl().
   */
  public function revokeJti(string $jti, string $field = '', ?int $ttl = NULL): void {
    if ($jti === '') {
      return;
    }
    if ($this->participation !== NULL) {
      $meta = $this->meta($jti);
      $stored_field = $meta['field'] ?? '';
      $protected = is_string($stored_field) && $this->usesPrimaryInventory($stored_field);
      if ($protected || $this->usesPrimaryInventory($field)
        || ($field === '' && $stored_field === '' && $this->participation->enabled())) {
        if ($meta === NULL || !$protected || ($field !== '' && $field !== $stored_field)) {
          throw new GrantParticipationException('The protected grant could not be identified.');
        }
        $cleanup = !$this->participation->enrolled($stored_field);
        $this->revokeProtected($this->grantFromMetadata($jti, $meta), $ttl, FALSE, $cleanup);
        return;
      }
    }
    $ok = $this->runLocked(self::redemptionLockName($jti), function () use ($jti, $field, $ttl): bool {
      // A repeat without coordinates cannot replace an authoritative kill.
      $store = $this->participation?->store();
      if (is_array($this->killExpiryStore()->get($jti))
        || ($store !== NULL && $store->tablesExist() && $store->killMark($jti) !== NULL)) {
        throw new GrantParticipationException('The protected kill requires its original scope.');
      }
      // Read the expiry before forget() deletes the row that holds it.
      $ttl = $this->killTtl($jti, $ttl);
      $this->redemptionStore()->setWithExpire($jti, PHP_INT_MAX, $ttl);
      $this->killExpiryStore()->setWithExpire($jti, $this->time->getRequestTime() + $ttl, $ttl);
      $this->forget($jti, $field);
      return TRUE;
    }, FALSE);
    if ($ok !== TRUE) {
      throw new GrantRevokeLockException('Revoke could not take the redemption lock.');
    }
  }

  /**
   * Signs and records a qualified grant while both writer locks are held.
   *
   * @param \Drupal\file_gate\ScopedGrant $grant
   *   The verified new grant identity.
   * @param string $subject_hash
   *   An optional existing File Gate subject binding.
   * @param \Closure(): string $sign
   *   File Gate's signer, unavailable to the host adapter.
   */
  public function mintScoped(ScopedGrant $grant, string $subject_hash, \Closure $sign): string {
    $signature = NULL;
    $participation = $this->requireParticipation();
    $ok = $participation->run('mint', $grant, function () use ($grant, $subject_hash, $sign, &$signature): bool {
      return $this->runLocked(self::redemptionLockName($grant->jti), function () use ($grant, $subject_hash, $sign, &$signature): bool {
        $this->store()->adoptGrant($grant->jti, $grant->field);
        $state = $this->readState($grant);
        if ($state->metadataPresent || $state->uses > 0 || $state->killed || $grant->expiresAt <= $this->time->getCurrentTime()) {
          return FALSE;
        }
        $signature = $sign();
        $this->writeMetadata($grant, $subject_hash, TRUE);
        // Start the counter at zero so every redemption is a conditional
        // UPDATE of an existing row.
        $store = $this->store();
        if ($store->counter($grant->jti, TRUE) === NULL) {
          $store->advanceCounter($grant->jti, NULL, 0, $grant->expiresAt);
        }
        if (!$this->readState($grant)->enrolledMint) {
          throw new GrantParticipationException('The minted grant could not be verified.');
        }
        return TRUE;
      });
    });
    if (!$ok || $signature === NULL) {
      throw new GrantParticipationException('The enrolled grant could not be minted.');
    }
    return $signature;
  }

  /**
   * Burns one use of a verified, enrolled grant.
   */
  public function consumeScoped(ScopedGrant $grant): bool {
    return $this->requireParticipation()->run('redeem', $grant, function () use ($grant): bool {
      return $this->runLocked(self::redemptionLockName($grant->jti), function () use ($grant): bool {
        $store = $this->store();
        $store->adoptGrant($grant->jti, $grant->field);
        $state = $this->readState($grant);
        if (!$state->metadataPresent || $state->enrolledMint !== ($grant->gateMethod !== NULL) || $state->killed || $state->uses >= $grant->maxUses || $grant->expiresAt <= $this->time->getCurrentTime()) {
          return FALSE;
        }
        // A conditional write: it fails if another request moved the counter
        // after readState() read it, whatever the lock backend did.
        $store->advanceCounter($grant->jti, $store->counter($grant->jti, TRUE), $state->uses + 1, $grant->expiresAt);
        if ($this->readState($grant)->uses !== $state->uses + 1) {
          throw new GrantParticipationException('The redeemed use could not be verified.');
        }
        return TRUE;
      });
    });
  }

  /**
   * Activates durable protection before the first grant operation.
   *
   * Call in the same native root as the host's enrollment decision.
   */
  public function protectField(string $field): void {
    $this->requireParticipation()->protectField($field);
  }

  /**
   * Inspects native state for an exact, server-known grant identity.
   *
   * Use the host writer fence for decisions spanning multiple reads. Absence
   * of metadata or an index entry does not prove revocation.
   */
  public function scopedState(ScopedGrant $grant): ScopedGrantState {
    $participation = $this->requireParticipation();
    $participation->assertEnrolledGrant($grant);
    $participation->assertNativeStorage();
    return $this->readState($grant);
  }

  /**
   * Finds live primary records for a field and file, independent of its index.
   *
   * Include records issued before enrollment and under other named classes.
   * Call while holding the host writer fence when using this as coverage proof.
   * Optional limits refuse the scan on overflow.
   *
   * @param string $field
   *   The enrolled field storage ID.
   * @param string|null $file_uuid
   *   Optional UUID of a specific file.
   * @param int|null $max_grants
   *   Maximum matching grants to return.
   * @param int|null $max_primary_rows
   *   Maximum native primary rows to scan, including unrelated fields.
   *
   * @return list<\Drupal\file_gate\ScopedGrant>
   *   Non-secret grant identities, including every class found in scope.
   */
  public function scopedGrants(string $field, ?string $file_uuid = NULL, ?int $max_grants = NULL, ?int $max_primary_rows = NULL): array {
    $participation = $this->requireParticipation();
    if (!$participation->enrolled($field) || $file_uuid === '' || ($max_grants !== NULL && $max_grants < 1)) {
      throw new GrantParticipationException('The requested resource is outside the qualified enrollment.');
    }
    $participation->assertNativeStorage();
    $out = [];
    foreach ($this->primaryRows($field, TRUE, $max_primary_rows) as $jti => $row) {
      $meta = $row['value'];
      if (!is_array($meta) || !is_string($meta['field'] ?? NULL) || !is_string($meta['f'] ?? NULL)) {
        throw new GrantParticipationException('Primary grant coverage could not be established.');
      }
      if ($meta['field'] === $field && ($file_uuid === NULL || $meta['f'] === $file_uuid)) {
        if ($max_grants !== NULL && count($out) === $max_grants) {
          throw new GrantParticipationException('The matching grants exceeded their qualified limit.');
        }
        $out[] = $this->grantFromMetadata((string) $jti, $meta);
      }
    }
    return $out;
  }

  /**
   * Revokes inside the host's already-open transaction.
   *
   * The result is provisional until the host commits its authority change.
   */
  public function revokeScoped(ScopedGrant $grant): ScopedGrantState {
    return $this->revokeProtected($grant, NULL, TRUE);
  }

  /**
   * Writes and verifies the full kill horizon before returning.
   */
  private function revokeProtected(ScopedGrant $grant, ?int $ttl, bool $nested, bool $cleanup = FALSE): ScopedGrantState {
    $verified = NULL;
    $verify = $nested ? function () use ($grant, &$verified): bool {
      $verified = $this->readState($grant);
      return $verified->killed && $verified->coordinatedKill && !$verified->metadataPresent;
    } : NULL;
    $operation = $cleanup ? 'cleanup_revoke' : 'revoke';
    $ok = $this->requireParticipation()->run($operation, $grant, function () use ($grant, $ttl, $cleanup, &$verified): bool {
      return $this->runLocked(self::redemptionLockName($grant->jti), function () use ($grant, $ttl, $cleanup, &$verified): bool {
        $store = $this->store();
        $store->adoptGrant($grant->jti, $grant->field);
        $state = $this->readState($grant);
        if (!$state->metadataPresent && !$state->killed) {
          return FALSE;
        }
        $now = $this->time->getRequestTime();
        $horizon = max(
          $grant->expiresAt + self::KILL_MARGIN,
          $state->killExpiresAt ?? 0,
          $now + min(GrantParticipation::MAX_STORE_EXPIRY - $now, max(self::MIN_KILL_TTL, $ttl ?? self::DEFAULT_KILL_TTL)),
        );
        // Kill first, then drop the record: a failure in between leaves a
        // killed grant that is still listed, never a live unlisted one.
        $store->advanceCounter($grant->jti, $store->counter($grant->jti, TRUE), PHP_INT_MAX, $horizon);
        $store->writeKill($grant->jti, $grant->coordinates(), $horizon, !$cleanup);
        $store->deletePrimary($grant->jti);
        $verified = $this->readState($grant);
        if (!$verified->killed || $verified->coordinatedKill === $cleanup || $verified->metadataPresent || $verified->killExpiresAt < $horizon) {
          throw new GrantParticipationException('The full grant kill horizon could not be verified.');
        }
        return TRUE;
      });
    }, $nested, $verify);
    if (!$ok || $verified === NULL) {
      throw new GrantParticipationException('The enrolled grant could not be revoked.');
    }
    return $verified;
  }

  /**
   * Reads exact identity, usage and both actual kill row horizons.
   */
  private function readState(ScopedGrant $grant): ScopedGrantState {
    $store = $this->store();
    $legacy = $store->legacyTableExists();
    $jti = $grant->jti;
    $primary = $store->primary($jti, TRUE);
    // A field enrolled in settings that has never completed an operation has
    // no marker yet, and its earlier grants are still in the key/value store.
    if ($primary === NULL && $legacy && $store->marker($grant->field) === NULL) {
      $primary = $store->legacy(self::META_COLLECTION, $jti, TRUE)[$jti] ?? NULL;
    }
    if ($primary !== NULL && (!is_array($primary['value']) || $this->grantFromMetadata($jti, $primary['value'])->coordinates() !== $grant->coordinates()
      || $primary['expires'] < $grant->expiresAt)) {
      throw new GrantParticipationException('The primary grant identity could not be verified.');
    }
    $redemption = $store->counter($jti, TRUE);
    $uses = 0;
    // A key/value counter can only add uses. It covers ordinary revokes and
    // redemptions recorded before the field was enrolled.
    foreach ([$redemption, $legacy ? ($store->legacy(self::REDEMPTION_COLLECTION, $jti, TRUE)[$jti] ?? NULL) : NULL] as $counter) {
      if ($counter === NULL) {
        continue;
      }
      if (!is_int($counter['value']) || $counter['value'] < 0 || $counter['expires'] < $grant->expiresAt) {
        throw new GrantParticipationException('The grant counter could not be verified.');
      }
      $uses = max($uses, $counter['value']);
    }
    $mark = $store->killMark($jti, TRUE);
    $expiry = $mark['value']['expires_at'] ?? NULL;
    $killed = $redemption !== NULL && $redemption['value'] === PHP_INT_MAX && is_int($expiry)
      && ($mark['value']['grant'] ?? NULL) === $grant->coordinates()
      && $expiry >= $grant->expiresAt + self::KILL_MARGIN
      && $mark['expires'] >= $expiry && $redemption['expires'] >= $expiry;
    return new ScopedGrantState(
      $primary !== NULL,
      $uses,
      $killed,
      $killed ? $expiry : NULL,
      ($primary['value']['transactional'] ?? FALSE) === TRUE,
      $killed && ($mark['value']['coordinated'] ?? FALSE) === TRUE,
    );
  }

  /**
   * Reads live primary records of a protected field.
   *
   * @param string $field
   *   The field storage key.
   * @param bool $current
   *   Whether to lock the rows when a transaction is open.
   * @param int|null $max_rows
   *   Refuse instead of truncating past this many scanned rows.
   *
   * @return array<string, array{value: mixed, expires: int}>
   *   Records keyed by jti.
   */
  private function primaryRows(string $field, bool $current = FALSE, ?int $max_rows = NULL): array {
    $store = $this->store();
    $rows = $store->primaries($field, current: $current, max_rows: $max_rows);
    if ($store->legacyTableExists() && $store->marker($field) === NULL) {
      foreach ($store->legacy(self::META_COLLECTION, current: $current, max_rows: $max_rows) as $jti => $row) {
        if (is_array($row['value']) && ($row['value']['field'] ?? NULL) === $field) {
          $rows += [(string) $jti => $row];
        }
      }
      if ($max_rows !== NULL && count($rows) > $max_rows) {
        throw new GrantParticipationException('The primary scan exceeded its qualified limit.');
      }
    }
    return $rows;
  }

  /**
   * Chooses primary inventory for enrolled or previously enrolled fields.
   */
  private function usesPrimaryInventory(string $field): bool {
    return $this->participation?->protectsField($field) ?? FALSE;
  }

  /**
   * Converts primary metadata to non-secret coordinates without coercion.
   */
  private function grantFromMetadata(string $jti, array $meta): ScopedGrant {
    if (($meta['jti'] ?? NULL) !== $jti || !is_string($meta['f'] ?? NULL) || !is_string($meta['field'] ?? NULL)
      || !array_key_exists('k', $meta) || ($meta['k'] !== NULL && !is_string($meta['k']))
      || !is_int($meta['exp'] ?? NULL) || !is_int($meta['max'] ?? NULL)
      || (array_key_exists('method', $meta) && !is_string($meta['method']))) {
      throw new GrantParticipationException('The primary grant identity is invalid.');
    }
    return new ScopedGrant($jti, $meta['f'], $meta['field'], $meta['k'], $meta['exp'], $meta['max'], $meta['method'] ?? NULL);
  }

  /**
   * Writes per-JTI metadata with its original expiry.
   */
  private function writeMetadata(ScopedGrant $grant, string $subject_hash, bool $enrolled = FALSE): void {
    $now = $this->time->getRequestTime();
    $meta = $grant->coordinates() + ['sh' => $subject_hash, 'created' => $now];
    if ($enrolled) {
      $meta['transactional'] = TRUE;
      $this->store()->insertPrimary($meta, $now + max(1, $grant->expiresAt - $now));
      return;
    }
    $this->metaStore()->setWithExpire($grant->jti, $meta, max(1, $grant->expiresAt - $now));
  }

  /**
   * Returns the required service without permitting fallback.
   */
  private function requireParticipation(): GrantParticipation {
    return $this->participation ?? throw new GrantParticipationException('The native grant participant is unavailable.');
  }

  /**
   * Returns the enrolled grant store without permitting fallback.
   */
  private function store(): EnrolledGrantStore {
    return $this->requireParticipation()->store();
  }

  /**
   * How long a kill mark for a jti must last, in seconds.
   *
   * The mark is an expiring redemption counter. If it lapses while the grant's
   * signature is still valid, the counter restarts from zero and the revoked
   * URL works again, with the grant already gone from the operator's list. So
   * the mark of a recorded grant always outlives the grant. With no record
   * there is no expiry to read, and the requested or default TTL stands. A
   * mark that already exists is never shortened: the first revoke removed the
   * record, so a repeat revoke is measured against the mark it left.
   *
   * @param string $jti
   *   Grant jti claim value.
   * @param int|null $requested
   *   Caller TTL in seconds, or NULL for DEFAULT_KILL_TTL.
   *
   * @return int
   *   The TTL to store.
   */
  private function killTtl(string $jti, ?int $requested): int {
    $now = $this->time->getRequestTime();
    $ttl = max(self::MIN_KILL_TTL, $requested ?? self::DEFAULT_KILL_TTL);
    $previous = $this->killExpiryStore()->get($jti, 0);
    $ttl = max($ttl, (int) (is_array($previous) ? ($previous['expires_at'] ?? 0) : $previous) - $now);
    $meta = $this->meta($jti);
    $exp = is_array($meta) ? (int) ($meta['exp'] ?? 0) : 0;
    $remaining = $exp - $now;
    if ($remaining <= 0) {
      return $ttl;
    }
    return max($ttl, $remaining + self::KILL_MARGIN);
  }

  /**
   * Removes inventory metadata for a jti (after revoke).
   */
  private function forget(string $jti, string $field = ''): void {
    if ($jti === '') {
      return;
    }
    $meta = $this->metaStore()->get($jti);
    $this->metaStore()->delete($jti);
    $field = $field !== '' ? $field : (is_array($meta) ? (string) ($meta['field'] ?? '') : '');
    if ($field === '') {
      return;
    }
    $index = $this->fieldIndexStore()->get($field, []);
    if (is_array($index) && isset($index[$jti])) {
      unset($index[$jti]);
      $this->fieldIndexStore()->set($field, $index);
    }
  }

  /**
   * Redemption-counter / kill-mark store.
   */
  private function redemptionStore(): KeyValueStoreExpirableInterface {
    return $this->keyValueExpirableFactory->get(self::REDEMPTION_COLLECTION);
  }

  /**
   * Kill-mark expiry store.
   */
  private function killExpiryStore(): KeyValueStoreExpirableInterface {
    return $this->keyValueExpirableFactory->get(self::KILL_EXPIRY_COLLECTION);
  }

  /**
   * Per-jti metadata store.
   */
  private function metaStore(): KeyValueStoreExpirableInterface {
    return $this->keyValueExpirableFactory->get(self::META_COLLECTION);
  }

  /**
   * Per-field jti index store.
   */
  private function fieldIndexStore(): KeyValueStoreExpirableInterface {
    return $this->keyValueExpirableFactory->get(self::FIELD_INDEX_COLLECTION);
  }

}
