<?php

declare(strict_types=1);

namespace Drupal\file_gate\Service;

use Drupal\Component\Datetime\TimeInterface;
use Drupal\Component\Serialization\SerializationInterface;
use Drupal\Core\Database\Connection;
use Drupal\file_gate\Exception\GrantParticipationException;

/**
 * Stores enrolled grant state in File Gate tables.
 *
 * Enrolled fields keep primary grant records, use counters, kill horizons
 * and the field protection marker in four tables that only File Gate writes.
 * A host can therefore protect them at the database level without taking
 * over a core table. The writes keep three invariants: a counter never
 * decreases, a kill horizon is never shortened, and a marker is never removed
 * by File Gate while the module is installed.
 *
 * Ordinary fields keep using core's expirable key/value store. Rows written
 * there by earlier releases are read through legacy() until they are adopted.
 *
 * This is not an integration API. Hosts use GrantInventory; only File Gate's
 * services, update hook and cron call this class.
 */
final class EnrolledGrantStore {

  /**
   * Primary grant records, one per JTI.
   */
  public const GRANT_TABLE = 'file_gate_enrolled_grant';

  /**
   * Use counters, one per JTI. PHP_INT_MAX marks a killed grant.
   */
  public const USE_TABLE = 'file_gate_enrolled_use';

  /**
   * Kill horizons, one per JTI, with the grant coordinates they cover.
   */
  public const KILL_TABLE = 'file_gate_enrolled_kill';

  /**
   * Durable protection markers, one per field storage key.
   */
  public const FIELD_TABLE = 'file_gate_enrolled_field';

  /**
   * The key/value table that earlier releases used for enrolled state.
   */
  public const LEGACY_TABLE = 'key_value_expire';

  /**
   * Rows garbage collected per table in one cron run.
   */
  public const GC_BATCH = 1000;

  /**
   * Whether the dedicated tables were seen; they never disappear at runtime.
   */
  private bool $tablesSeen = FALSE;

  /**
   * Constructs the store.
   */
  public function __construct(
    private readonly Connection $database,
    private readonly TimeInterface $time,
    private readonly SerializationInterface $serializer,
  ) {}

  /**
   * Returns the schema of the dedicated tables.
   *
   * @return array<string, array<string, mixed>>
   *   Schema API definitions keyed by table name.
   */
  public static function schema(): array {
    $jti = [
      'type' => 'varchar_ascii',
      'length' => 128,
      'not null' => TRUE,
      // Exact, case-sensitive keys on every driver.
      'binary' => TRUE,
      'description' => 'Grant jti claim.',
    ];
    $field = [
      'type' => 'varchar_ascii',
      'length' => 255,
      'not null' => TRUE,
      // Exact, case-sensitive keys on every driver.
      'binary' => TRUE,
      'description' => 'Field storage key (entity_type.field_name).',
    ];
    $file = [
      'type' => 'varchar_ascii',
      'length' => 128,
      'not null' => TRUE,
      // Exact, case-sensitive keys on every driver.
      'binary' => TRUE,
      'description' => 'File UUID.',
    ];
    $class = [
      'type' => 'varchar',
      'length' => 255,
      'not null' => FALSE,
      'description' => 'Named signing credential, or NULL for the site secret.',
    ];
    $method = [
      'type' => 'varchar_ascii',
      'length' => 64,
      'not null' => FALSE,
      'description' => 'Qualified gate method, or NULL for a baseline grant.',
    ];
    $big = static fn (string $description): array => [
      'type' => 'int',
      'size' => 'big',
      'not null' => TRUE,
      'default' => 0,
      'description' => $description,
    ];
    return [
      self::GRANT_TABLE => [
        'description' => 'Primary records of usage-limited grants on enrolled File Gate fields.',
        'fields' => [
          'jti' => $jti,
          'field' => $field,
          'file_uuid' => $file,
          'grant_class' => $class,
          'method' => $method,
          'exp' => $big('Signed grant expiry (Unix time).'),
          'max_uses' => $big('Signed use cap.'),
          'subject_hash' => [
            'type' => 'varchar',
            'length' => 255,
            'not null' => TRUE,
            'default' => '',
            'description' => 'Optional subject binding claim.',
          ],
          'created' => $big('When the record was written (Unix time).'),
          'transactional' => [
            'type' => 'int',
            'size' => 'tiny',
            'not null' => TRUE,
            'default' => 0,
            'description' => 'Whether the grant was minted through a host transaction.',
          ],
          'expire' => $big('When the record may be garbage collected (Unix time).'),
        ],
        'primary key' => ['jti'],
        'indexes' => [
          'field_file' => ['field', 'file_uuid'],
          'expire' => ['expire'],
        ],
      ],
      self::USE_TABLE => [
        'description' => 'Use counters of enrolled File Gate grants. They never decrease.',
        'fields' => [
          'jti' => $jti,
          'uses' => $big('Uses consumed; PHP_INT_MAX marks a killed grant.'),
          'expire' => $big('When the counter may be garbage collected (Unix time).'),
        ],
        'primary key' => ['jti'],
        'indexes' => [
          'expire' => ['expire'],
        ],
      ],
      self::KILL_TABLE => [
        'description' => 'Kill horizons of revoked enrolled File Gate grants. They are never shortened.',
        'fields' => [
          'jti' => $jti,
          'field' => $field,
          'file_uuid' => $file,
          'grant_class' => $class,
          'method' => $method,
          'exp' => $big('Signed grant expiry (Unix time).'),
          'max_uses' => $big('Signed use cap.'),
          'coordinated' => [
            'type' => 'int',
            'size' => 'tiny',
            'not null' => TRUE,
            'default' => 0,
            'description' => 'Whether the host participated in the revoke.',
          ],
          'expires_at' => $big('Kill horizon and garbage collection time (Unix time).'),
        ],
        'primary key' => ['jti'],
        'indexes' => [
          'expires_at' => ['expires_at'],
        ],
      ],
      self::FIELD_TABLE => [
        'description' => 'Durable protection markers of enrolled File Gate fields. File Gate never deletes them.',
        'fields' => [
          'field' => $field,
          'grant_class' => [
            'type' => 'varchar',
            'length' => 255,
            'not null' => TRUE,
            'description' => 'Named signing credential qualified for the field.',
          ],
          'method' => [
            'type' => 'varchar_ascii',
            'length' => 64,
            'not null' => TRUE,
            'description' => 'Gate method qualified for the field.',
          ],
          'created' => $big('When the marker was written (Unix time).'),
        ],
        'primary key' => ['field'],
      ],
    ];
  }

  /**
   * Returns whether all four dedicated tables exist.
   */
  public function tablesExist(): bool {
    if ($this->tablesSeen) {
      return TRUE;
    }
    try {
      $schema = $this->database->schema();
      foreach (array_keys(self::schema()) as $table) {
        if (!$schema->tableExists($table)) {
          return FALSE;
        }
      }
    }
    catch (\Throwable) {
      throw new GrantParticipationException('The enrolled grant tables could not be inspected.');
    }
    return $this->tablesSeen = TRUE;
  }

  /**
   * Reads one live primary record.
   *
   * @return array{value: array<string, mixed>, expires: int}|null
   *   The record in the shape GrantInventory::meta() returns, or NULL.
   */
  public function primary(string $jti, bool $current = FALSE): ?array {
    return $this->primaries(NULL, NULL, $jti, $current)[$jti] ?? NULL;
  }

  /**
   * Reads live primary records by field, file or JTI.
   *
   * @param string|null $field
   *   Field storage key, or NULL for any field.
   * @param string|null $file_uuid
   *   File UUID, or NULL for any file.
   * @param string|null $jti
   *   Grant JTI, or NULL for any grant.
   * @param bool $current
   *   Whether to lock the rows when a transaction is open.
   * @param int|null $max_rows
   *   Refuse instead of truncating past this many rows.
   *
   * @return array<string, array{value: array<string, mixed>, expires: int}>
   *   Records keyed by JTI.
   */
  public function primaries(?string $field, ?string $file_uuid = NULL, ?string $jti = NULL, bool $current = FALSE, ?int $max_rows = NULL): array {
    $rows = [];
    foreach ($this->select(self::GRANT_TABLE, 'expire', $current, $max_rows, array_filter([
      'field' => $field,
      'file_uuid' => $file_uuid,
      'jti' => $jti,
    ], static fn (?string $value): bool => $value !== NULL)) as $row) {
      $meta = [
        'jti' => (string) $row->jti,
        'f' => (string) $row->file_uuid,
        'field' => (string) $row->field,
        'exp' => (int) $row->exp,
        'k' => $row->grant_class === NULL ? NULL : (string) $row->grant_class,
        'max' => (int) $row->max_uses,
      ];
      if ($row->method !== NULL) {
        $meta['method'] = (string) $row->method;
      }
      $meta += ['sh' => (string) $row->subject_hash, 'created' => (int) $row->created];
      if ((int) $row->transactional === 1) {
        $meta['transactional'] = TRUE;
      }
      $rows[$meta['jti']] = ['value' => $meta, 'expires' => (int) $row->expire];
    }
    return $rows;
  }

  /**
   * Inserts a new primary record. An existing JTI fails the write.
   *
   * @param array<string, mixed> $meta
   *   Record in the shape GrantInventory::meta() returns.
   * @param int $expire
   *   When the record may be garbage collected.
   */
  public function insertPrimary(array $meta, int $expire): void {
    self::assertRecord($meta);
    $this->guard(fn () => $this->database->insert(self::GRANT_TABLE)->fields([
      'jti' => $meta['jti'],
      'field' => $meta['field'],
      'file_uuid' => $meta['f'],
      'grant_class' => $meta['k'],
      'method' => $meta['method'] ?? NULL,
      'exp' => $meta['exp'],
      'max_uses' => $meta['max'],
      'subject_hash' => $meta['sh'] ?? '',
      'created' => $meta['created'] ?? $this->time->getRequestTime(),
      'transactional' => ($meta['transactional'] ?? FALSE) === TRUE ? 1 : 0,
      'expire' => $expire,
    ])->execute());
  }

  /**
   * Deletes a primary record. Revoke writes the kill first.
   */
  public function deletePrimary(string $jti): void {
    $this->guard(fn () => $this->database->delete(self::GRANT_TABLE)->condition('jti', $jti)->execute());
  }

  /**
   * Reads one live use counter.
   *
   * @return array{value: int, expires: int}|null
   *   The counter and its garbage collection time, or NULL.
   */
  public function counter(string $jti, bool $current = FALSE): ?array {
    foreach ($this->select(self::USE_TABLE, 'expire', $current, NULL, ['jti' => $jti]) as $row) {
      return ['value' => (int) $row->uses, 'expires' => (int) $row->expire];
    }
    return NULL;
  }

  /**
   * Moves a counter forward with a conditional write.
   *
   * The UPDATE only applies when the row still holds the values the caller
   * read. A concurrent writer that moved it first makes this call fail, so
   * two requests can never both spend the same use. Without a previous row,
   * the INSERT fails on the primary key instead.
   *
   * @param string $jti
   *   Grant JTI.
   * @param array{value: int, expires: int}|null $previous
   *   The counter as read by the caller, from counter().
   * @param int $uses
   *   The new count. It must not be lower than the previous count.
   * @param int $expire
   *   The requested garbage collection time. It is never shortened.
   */
  public function advanceCounter(string $jti, ?array $previous, int $uses, int $expire): void {
    if ($uses < 0 || ($previous !== NULL && $uses < $previous['value'])) {
      throw new GrantParticipationException('A grant counter cannot decrease.');
    }
    if ($previous === NULL) {
      $this->guard(fn () => $this->database->insert(self::USE_TABLE)
        ->fields(['jti' => $jti, 'uses' => $uses, 'expire' => $expire])
        ->execute());
      return;
    }
    $changed = $this->guard(fn () => $this->database->update(self::USE_TABLE)
      ->fields(['uses' => $uses, 'expire' => max($expire, $previous['expires'])])
      ->condition('jti', $jti)
      ->condition('uses', $previous['value'])
      ->condition('expire', $previous['expires'])
      ->execute());
    if ((int) $changed !== 1) {
      throw new GrantParticipationException('The grant counter changed concurrently.');
    }
  }

  /**
   * Reads one live kill horizon.
   *
   * @return array{value: array{expires_at: int, grant: array<string, mixed>, coordinated: bool}, expires: int}|null
   *   The kill and its garbage collection time, or NULL.
   */
  public function killMark(string $jti, bool $current = FALSE): ?array {
    foreach ($this->select(self::KILL_TABLE, 'expires_at', $current, NULL, ['jti' => $jti]) as $row) {
      $grant = [
        'jti' => (string) $row->jti,
        'f' => (string) $row->file_uuid,
        'field' => (string) $row->field,
        'exp' => (int) $row->exp,
        'k' => $row->grant_class === NULL ? NULL : (string) $row->grant_class,
        'max' => (int) $row->max_uses,
      ];
      if ($row->method !== NULL) {
        $grant['method'] = (string) $row->method;
      }
      return [
        'value' => [
          'expires_at' => (int) $row->expires_at,
          'grant' => $grant,
          'coordinated' => (int) $row->coordinated === 1,
        ],
        'expires' => (int) $row->expires_at,
      ];
    }
    return NULL;
  }

  /**
   * Writes a kill horizon that is never shorter than an existing one.
   *
   * @param string $jti
   *   Grant JTI.
   * @param array<string, mixed> $grant
   *   Grant coordinates, from ScopedGrant::coordinates().
   * @param int $horizon
   *   The kill horizon.
   * @param bool $coordinated
   *   Whether the host participated.
   */
  public function writeKill(string $jti, array $grant, int $horizon, bool $coordinated): void {
    self::assertRecord($grant);
    if ($grant['jti'] !== $jti) {
      throw new GrantParticipationException('The kill identity is invalid.');
    }
    $fields = [
      'field' => $grant['field'],
      'file_uuid' => $grant['f'],
      'grant_class' => $grant['k'],
      'method' => $grant['method'] ?? NULL,
      'exp' => $grant['exp'],
      'max_uses' => $grant['max'],
      'coordinated' => $coordinated ? 1 : 0,
      'expires_at' => $horizon,
    ];
    // Read every row, expired or not, so the primary key decides the path.
    $existing = $this->guard(function () use ($jti): mixed {
      $query = $this->database->select(self::KILL_TABLE, 't')->fields('t', ['expires_at']);
      $query->condition('jti', $jti);
      $query->forUpdate($this->database->inTransaction());
      return $query->execute()->fetchField();
    });
    if ($existing === FALSE) {
      $this->guard(fn () => $this->database->insert(self::KILL_TABLE)->fields(['jti' => $jti] + $fields)->execute());
      return;
    }
    if ((int) $existing > $horizon && (int) $existing > $this->time->getRequestTime()) {
      throw new GrantParticipationException('A kill horizon cannot be shortened.');
    }
    $changed = $this->guard(fn () => $this->database->update(self::KILL_TABLE)
      ->fields($fields)
      ->condition('jti', $jti)
      ->condition('expires_at', (int) $existing)
      ->execute());
    if ((int) $changed !== 1) {
      throw new GrantParticipationException('The kill horizon changed concurrently.');
    }
  }

  /**
   * Reads a durable field marker.
   *
   * @return array{value: array{class: string, method: string}, expires: int}|null
   *   The qualified scope, or NULL. Markers never expire.
   */
  public function marker(string $field, bool $current = FALSE): ?array {
    foreach ($this->select(self::FIELD_TABLE, NULL, $current, NULL, ['field' => $field]) as $row) {
      return [
        'value' => ['class' => (string) $row->grant_class, 'method' => (string) $row->method],
        'expires' => GrantParticipation::MAX_STORE_EXPIRY,
      ];
    }
    return NULL;
  }

  /**
   * Inserts a durable field marker. An existing marker fails the write.
   *
   * @param string $field
   *   Field storage key.
   * @param array{class: string, method: string} $scope
   *   The qualified scope.
   */
  public function insertMarker(string $field, array $scope): void {
    $this->guard(fn () => $this->database->insert(self::FIELD_TABLE)->fields([
      'field' => $field,
      'grant_class' => $scope['class'],
      'method' => $scope['method'],
      'created' => $this->time->getRequestTime(),
    ])->execute());
  }

  /**
   * Deletes expired grant records, counters and kills. Markers stay.
   *
   * A counter or kill is only removed once its own horizon has passed, and
   * both outlive the signed expiry of the grant they cover.
   *
   * @return int
   *   The number of rows deleted.
   */
  public function garbageCollect(int $limit = self::GC_BATCH): int {
    $now = $this->time->getRequestTime();
    $deleted = 0;
    foreach ([
      self::GRANT_TABLE => 'expire',
      self::USE_TABLE => 'expire',
      self::KILL_TABLE => 'expires_at',
    ] as $table => $column) {
      $jtis = $this->guard(fn () => $this->database->select($table, 't')
        ->fields('t', ['jti'])
        ->condition($column, $now, '<=')
        ->range(0, $limit)
        ->execute()
        ->fetchCol());
      if ($jtis === []) {
        continue;
      }
      $deleted += (int) $this->guard(fn () => $this->database->delete($table)
        ->condition('jti', $jtis, 'IN')
        ->condition($column, $now, '<=')
        ->execute());
    }
    return $deleted;
  }

  /**
   * Reads key/value rows written by earlier releases.
   *
   * Native key/value methods may treat a missing table as empty. A strict
   * read also returns the actual storage expiry of each counter and mark.
   *
   * @return array<string, array{value: mixed, expires: int}>
   *   The rows, keyed by their exact name.
   */
  public function legacy(string $collection, ?string $name = NULL, bool $current = FALSE, ?int $max_rows = NULL): array {
    try {
      $query = $this->database->select(self::LEGACY_TABLE, 'kv')
        ->fields('kv', ['collection', 'name', 'value', 'expire'])
        ->condition('collection', $collection)
        ->condition('expire', $this->time->getRequestTime(), '>');
      if ($name !== NULL) {
        $query->condition('name', $name);
      }
      // A MySQL root may already have established a repeatable-read snapshot
      // before waiting on the host fence. Read the current rows under it.
      if ($current && $this->database->inTransaction()) {
        $query->forUpdate();
      }
      if ($max_rows !== NULL) {
        self::assertLimit($max_rows);
        $query->range(0, $max_rows + 1);
      }
      $rows = [];
      foreach ($query->execute() as $row) {
        if ($max_rows !== NULL && count($rows) === $max_rows) {
          throw new GrantParticipationException('The primary scan exceeded its qualified limit.');
        }
        if ($row->collection !== $collection || ($name !== NULL && $row->name !== $name)) {
          throw new GrantParticipationException('A stored grant key differs from the requested key.');
        }
        $value = is_resource($row->value) ? stream_get_contents($row->value) : $row->value;
        $rows[$row->name] = [
          'value' => $this->serializer->decode($value),
          'expires' => (int) $row->expire,
        ];
      }
      return $rows;
    }
    catch (GrantParticipationException $exception) {
      throw $exception;
    }
    catch (\Throwable) {
      throw new GrantParticipationException('The native grant state could not be read.');
    }
  }

  /**
   * Returns whether the legacy key/value table exists.
   */
  public function legacyTableExists(): bool {
    try {
      return $this->database->schema()->tableExists(self::LEGACY_TABLE);
    }
    catch (\Throwable) {
      throw new GrantParticipationException('The legacy grant table could not be inspected.');
    }
  }

  /**
   * Moves one grant's legacy key/value rows into the dedicated tables.
   *
   * Runs inside the caller's transaction. The legacy primary record must name
   * the expected field; a record for another field stays where it is.
   */
  public function adoptGrant(string $jti, string $field): void {
    if (!$this->legacyTableExists()) {
      return;
    }
    $meta = $this->legacy(GrantInventory::META_COLLECTION, $jti, TRUE)[$jti] ?? NULL;
    if ($meta !== NULL && is_array($meta['value']) && ($meta['value']['field'] ?? NULL) === $field) {
      $this->adoptRows([$jti => $meta], []);
    }
  }

  /**
   * Moves every legacy row of one protected field into the dedicated tables.
   *
   * Runs inside the caller's transaction. It copies primary records with
   * their counters, and kill marks with their counters. It verifies each
   * copy against its source before it deletes the source. Any disagreement
   * throws, so the caller rolls everything back.
   *
   * @return array{grants: int, kills: int, markers: int}
   *   Rows moved.
   */
  public function adoptField(string $field): array {
    $moved = ['grants' => 0, 'kills' => 0, 'markers' => 0];
    if (!$this->database->inTransaction()) {
      throw new GrantParticipationException('Adoption requires a transaction.');
    }
    if (!$this->legacyTableExists()) {
      return $moved;
    }
    $marker = $this->legacy(GrantInventory::PRIMARY_FIELDS_COLLECTION, $field, TRUE)[$field] ?? NULL;
    if ($marker !== NULL) {
      $scope = $marker['value'];
      if (!is_array($scope) || !is_string($scope['class'] ?? NULL) || $scope['class'] === ''
        || !is_string($scope['method'] ?? NULL) || $scope['method'] === '' || count($scope) !== 2) {
        throw new GrantParticipationException('A legacy field marker is invalid.');
      }
      $expected = ['class' => $scope['class'], 'method' => $scope['method']];
      if ($this->marker($field, TRUE) === NULL) {
        $this->insertMarker($field, $expected);
      }
      if (($this->marker($field, TRUE)['value'] ?? NULL) !== $expected) {
        throw new GrantParticipationException('A legacy field marker disagrees with its destination.');
      }
      $moved['markers'] = 1;
    }

    $grants = [];
    foreach ($this->legacy(GrantInventory::META_COLLECTION, current: TRUE) as $jti => $row) {
      if (!is_array($row['value'])) {
        throw new GrantParticipationException('A legacy grant record is invalid.');
      }
      if (($row['value']['field'] ?? NULL) === $field) {
        $grants[(string) $jti] = $row;
      }
    }
    $kills = [];
    foreach ($this->legacy(GrantInventory::KILL_EXPIRY_COLLECTION, current: TRUE) as $jti => $row) {
      // An integer is an ordinary revoke's expiry. It has no field and
      // stays with ordinary key/value state.
      if (is_array($row['value']) && ($row['value']['grant']['field'] ?? NULL) === $field) {
        $kills[(string) $jti] = $row;
      }
    }
    $this->adoptRows($grants, $kills);
    $moved['grants'] = count($grants);
    $moved['kills'] = count($kills);

    if ($marker !== NULL) {
      $this->deleteLegacy(GrantInventory::PRIMARY_FIELDS_COLLECTION, [$field]);
    }
    return $moved;
  }

  /**
   * Returns field keys that have a legacy key/value marker.
   *
   * @return list<string>
   *   Field storage keys.
   */
  public function legacyMarkedFields(): array {
    if (!$this->legacyTableExists()) {
      return [];
    }
    return array_map('strval', array_keys($this->legacy(GrantInventory::PRIMARY_FIELDS_COLLECTION)));
  }

  /**
   * Copies, verifies and deletes legacy grant and kill rows.
   *
   * @param array<string, array{value: mixed, expires: int}> $grants
   *   Legacy primary records keyed by JTI.
   * @param array<string, array{value: mixed, expires: int}> $kills
   *   Legacy typed kill marks keyed by JTI.
   */
  private function adoptRows(array $grants, array $kills): void {
    $counters = [];
    foreach (array_keys($grants + $kills) as $jti) {
      $jti = (string) $jti;
      $counter = $this->legacy(GrantInventory::REDEMPTION_COLLECTION, $jti, TRUE)[$jti] ?? NULL;
      if ($counter !== NULL && (!is_int($counter['value']) || $counter['value'] < 0)) {
        throw new GrantParticipationException('A legacy grant counter is invalid.');
      }
      $counters[$jti] = $counter;
    }

    foreach ($grants as $jti => $row) {
      $jti = (string) $jti;
      $meta = $row['value'];
      if (!is_array($meta) || ($meta['jti'] ?? NULL) !== $jti) {
        throw new GrantParticipationException('A legacy grant record is invalid.');
      }
      self::assertRecord($meta);
      $existing = $this->primary($jti, TRUE);
      if ($existing === NULL) {
        $this->insertPrimary($meta, $row['expires']);
      }
      $copy = $this->primary($jti, TRUE);
      if ($copy === NULL || !self::sameRecord($meta, $copy['value']) || $copy['expires'] < min($row['expires'], (int) $meta['exp'])) {
        throw new GrantParticipationException('A legacy grant record disagrees with its destination.');
      }
    }

    foreach ($kills as $jti => $row) {
      $jti = (string) $jti;
      $mark = $row['value'];
      if (!is_array($mark) || !is_int($mark['expires_at'] ?? NULL) || !is_array($mark['grant'] ?? NULL)
        || !is_bool($mark['coordinated'] ?? NULL)) {
        throw new GrantParticipationException('A legacy kill mark is invalid.');
      }
      $existing = $this->killMark($jti, TRUE);
      if ($existing === NULL || $existing['value']['expires_at'] < $mark['expires_at']) {
        $this->writeKill($jti, $mark['grant'], $mark['expires_at'], $mark['coordinated']);
      }
      $copy = $this->killMark($jti, TRUE);
      if ($copy === NULL || $copy['value']['expires_at'] < $mark['expires_at'] || $copy['value']['grant'] !== $mark['grant']) {
        throw new GrantParticipationException('A legacy kill mark disagrees with its destination.');
      }
    }

    foreach ($counters as $jti => $counter) {
      if ($counter === NULL) {
        continue;
      }
      $existing = $this->counter($jti, TRUE);
      if ($existing === NULL || $existing['value'] < $counter['value'] || $existing['expires'] < $counter['expires']) {
        $this->advanceCounter($jti, $existing, max($existing['value'] ?? 0, $counter['value']), $counter['expires']);
      }
      $copy = $this->counter($jti, TRUE);
      if ($copy === NULL || $copy['value'] < $counter['value'] || $copy['expires'] < $counter['expires']) {
        throw new GrantParticipationException('A legacy grant counter disagrees with its destination.');
      }
    }

    $this->deleteLegacy(GrantInventory::META_COLLECTION, array_keys($grants));
    $this->deleteLegacy(GrantInventory::KILL_EXPIRY_COLLECTION, array_keys($kills));
    $this->deleteLegacy(GrantInventory::REDEMPTION_COLLECTION, array_keys(array_filter($counters)));
  }

  /**
   * Deletes legacy rows and verifies they are gone.
   *
   * @param string $collection
   *   The key/value collection.
   * @param array<int|string> $names
   *   Row names.
   */
  private function deleteLegacy(string $collection, array $names): void {
    $names = array_map('strval', $names);
    foreach (array_chunk($names, 500) as $chunk) {
      $this->guard(fn () => $this->database->delete(self::LEGACY_TABLE)
        ->condition('collection', $collection)
        ->condition('name', $chunk, 'IN')
        ->execute());
      $left = $this->guard(fn () => $this->database->select(self::LEGACY_TABLE, 'kv')
        ->condition('collection', $collection)
        ->condition('name', $chunk, 'IN')
        ->countQuery()
        ->execute()
        ->fetchField());
      if ((int) $left !== 0) {
        throw new GrantParticipationException('A legacy grant row could not be removed.');
      }
    }
  }

  /**
   * Runs a live-row select against a dedicated table.
   *
   * @param string $table
   *   The table.
   * @param string|null $expiry
   *   The expiry column, or NULL for rows that never expire.
   * @param bool $current
   *   Whether to lock the rows when a transaction is open.
   * @param int|null $max_rows
   *   Refuse instead of truncating past this many rows.
   * @param array<string, string> $conditions
   *   Equality conditions.
   *
   * @return list<object>
   *   The rows.
   */
  private function select(string $table, ?string $expiry, bool $current, ?int $max_rows, array $conditions): array {
    if ($max_rows !== NULL) {
      self::assertLimit($max_rows);
    }
    $rows = $this->guard(function () use ($table, $expiry, $current, $max_rows, $conditions): array {
      $query = $this->database->select($table, 't')->fields('t');
      foreach ($conditions as $column => $value) {
        $query->condition($column, $value);
      }
      if ($expiry !== NULL) {
        $query->condition($expiry, $this->time->getRequestTime(), '>');
      }
      if ($current && $this->database->inTransaction()) {
        $query->forUpdate();
      }
      if ($max_rows !== NULL) {
        $query->range(0, $max_rows + 1);
      }
      return $query->execute()->fetchAll();
    });
    if ($max_rows !== NULL && count($rows) > $max_rows) {
      throw new GrantParticipationException('The primary scan exceeded its qualified limit.');
    }
    foreach ($rows as $row) {
      foreach ($conditions as $column => $value) {
        if ((string) $row->{$column} !== $value) {
          throw new GrantParticipationException('A stored grant key differs from the requested key.');
        }
      }
    }
    return $rows;
  }

  /**
   * Runs a database call and converts any failure to a refusal.
   *
   * @param \Closure(): T $call
   *   The call.
   *
   * @return T
   *   The call's result.
   *
   * @template T
   */
  private function guard(\Closure $call): mixed {
    try {
      return $call();
    }
    catch (GrantParticipationException $exception) {
      throw $exception;
    }
    catch (\Throwable) {
      throw new GrantParticipationException('The enrolled grant state could not be accessed.');
    }
  }

  /**
   * Validates a scan limit.
   */
  private static function assertLimit(int $max_rows): void {
    if ($max_rows < 1 || $max_rows === PHP_INT_MAX) {
      throw new GrantParticipationException('The primary scan limit is invalid.');
    }
  }

  /**
   * Validates a primary record or kill coordinates without coercion.
   *
   * @param array<string, mixed> $meta
   *   The record.
   */
  private static function assertRecord(array $meta): void {
    $allowed = ['jti', 'f', 'field', 'exp', 'k', 'max', 'method', 'sh', 'created', 'transactional'];
    if (array_diff(array_keys($meta), $allowed) !== []
      || !is_string($meta['jti'] ?? NULL) || $meta['jti'] === '' || strlen($meta['jti']) > 128
      || !is_string($meta['f'] ?? NULL) || strlen($meta['f']) > 128
      || !is_string($meta['field'] ?? NULL) || $meta['field'] === '' || strlen($meta['field']) > 255
      || !array_key_exists('k', $meta) || ($meta['k'] !== NULL && !is_string($meta['k']))
      || !is_int($meta['exp'] ?? NULL) || !is_int($meta['max'] ?? NULL)
      || (array_key_exists('method', $meta) && !is_string($meta['method']))
      || (array_key_exists('sh', $meta) && !is_string($meta['sh']))
      || (array_key_exists('created', $meta) && !is_int($meta['created']))
      || (array_key_exists('transactional', $meta) && $meta['transactional'] !== TRUE)) {
      throw new GrantParticipationException('The grant record is invalid.');
    }
  }

  /**
   * Compares a source record with its copy, ignoring key order.
   *
   * @param array<string, mixed> $source
   *   The legacy record.
   * @param array<string, mixed> $copy
   *   The dedicated record.
   */
  private static function sameRecord(array $source, array $copy): bool {
    $source += ['sh' => '', 'created' => $copy['created'] ?? 0];
    ksort($source);
    ksort($copy);
    return $source === $copy;
  }

}
