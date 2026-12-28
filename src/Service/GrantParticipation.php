<?php

declare(strict_types=1);

namespace Drupal\file_gate\Service;

use Drupal\Core\Database\Connection;
use Drupal\Core\Database\Transaction;
use Drupal\Core\Database\Transaction\ClientConnectionTransactionState;
use Drupal\Core\Database\Transaction\TransactionManagerBase;
use Drupal\Core\Lock\DatabaseLockBackend;
use Drupal\Core\Lock\LockBackendInterface;
use Drupal\Core\Site\Settings;
use Drupal\file_gate\Exception\GrantParticipationException;
use Drupal\file_gate\GrantParticipantInterface;
use Drupal\file_gate\Plugin\GateMethod\SignedUrl;
use Drupal\file_gate\ScopedGrant;
use Drupal\sqlite\Driver\Database\sqlite\PDOConnection as LegacySqlitePdoConnection;

/**
 * Qualifies native grant storage and verifies host transaction participation.
 *
 * @internal
 */
final class GrantParticipation {

  public const SETTINGS_KEY = 'file_gate.transactional_grant_fields';
  public const MAX_STORE_EXPIRY = 2147483647;
  private const METHOD_CLASSES = [
    'signed_url' => SignedUrl::class,
    'assurance' => 'Drupal\file_gate_assurance\Plugin\GateMethod\Assurance',
  ];

  /**
   * Constructs the participation service.
   */
  public function __construct(
    private readonly Connection $database,
    private readonly EnrolledGrantStore $store,
    private readonly LockBackendInterface $lock,
    private readonly ?GrantParticipantInterface $participant = NULL,
  ) {}

  /**
   * Returns the store that holds enrolled grant state.
   */
  public function store(): EnrolledGrantStore {
    return $this->store;
  }

  /**
   * Returns whether this field requires transactional grant operations.
   */
  public function enrolled(string $field): bool {
    return array_key_exists($field, $this->enrollment());
  }

  /**
   * Returns whether active settings or a native marker protect the field.
   */
  public function protectsField(string $field): bool {
    if ($field === '' || $this->enrolled($field)) {
      return $field !== '';
    }
    // Read the File Gate tables directly, even when the site's key/value
    // factory was replaced. Losing a backend cannot make a protected field
    // ordinary. A marker an earlier release wrote, and the update has not
    // moved yet, also protects the field.
    if ($this->store->tablesExist() && $this->store->marker($field) !== NULL) {
      return TRUE;
    }
    // A fresh site with no expirable storage has never persisted a marker.
    return $this->store->legacyTableExists()
      && $this->store->legacy(GrantInventory::PRIMARY_FIELDS_COLLECTION, $field) !== [];
  }

  /**
   * Activates durable fail-closed protection in a caller-owned transaction.
   */
  public function protectField(string $field): void {
    if ($this->participant === NULL || $this->method($field) === NULL || !$this->database->inTransaction()) {
      throw new GrantParticipationException('Field activation requires the enrolled host transaction.');
    }
    $this->assertNativeStorage();
    $this->persistProtection($field);
  }

  /**
   * Returns whether any fields require transactional grant operations.
   */
  public function enabled(): bool {
    return $this->enrollment() !== [];
  }

  /**
   * Returns the exact method configured for an enrolled field.
   */
  public function method(string $field): ?string {
    return $this->qualifiedScope($field)['method'] ?? NULL;
  }

  /**
   * Checks both the plugin ID and the exact qualified PHP implementation.
   */
  public function supportsPlugin(string $method, string $class): bool {
    return (self::METHOD_CLASSES[$method] ?? NULL) === $class;
  }

  /**
   * Validates exact named class and representable original expiry.
   */
  public function assertEnrolledGrant(ScopedGrant $grant): void {
    $this->assertGrantScope($grant, $this->qualifiedScope($grant->field));
  }

  /**
   * Validates coordinates against an active or durable field scope.
   */
  private function assertGrantScope(ScopedGrant $grant, ?array $scope): void {
    if (!is_string($scope['class'] ?? NULL) || $scope['class'] === '' || $scope['class'] !== $grant->grantClass
      || !is_string($scope['method'] ?? NULL) || !isset(self::METHOD_CLASSES[$scope['method']])
      || ($grant->gateMethod !== NULL && $grant->gateMethod !== $scope['method'])
      || $grant->jti === '' || $grant->fileUuid === '' || $grant->maxUses <= 0
      || $grant->expiresAt <= 0 || $grant->expiresAt > self::MAX_STORE_EXPIRY - GrantInventory::KILL_MARGIN) {
      throw new GrantParticipationException('Grant scope is outside the qualified enrollment.');
    }
  }

  /**
   * Verifies an operation joined exactly one live root.
   *
   * @param string $operation
   *   The native operation.
   * @param \Drupal\file_gate\ScopedGrant $grant
   *   The scoped grant.
   * @param \Closure(): bool $effect
   *   The native effect.
   * @param bool $nested
   *   Whether this explicitly provisional revoke joins an existing root.
   * @param \Closure(): bool|null $verify
   *   Optional evidence to verify before a provisional operation returns.
   */
  public function run(string $operation, ScopedGrant $grant, \Closure $effect, bool $nested = FALSE, ?\Closure $verify = NULL): bool {
    $cleanup = $operation === 'cleanup_revoke';
    $participant = $this->participant;
    if ($this->database->inTransaction() !== $nested || (!$cleanup && $participant === NULL)) {
      throw new GrantParticipationException('The native grant transaction is unavailable.');
    }
    $this->assertNativeStorage();
    if ($cleanup) {
      if ($nested || $this->enrolled($grant->field)) {
        throw new GrantParticipationException('Cleanup requires a previously enrolled field.');
      }
      $marker = $this->store->marker($grant->field, TRUE);
      if ($marker === NULL || $marker['expires'] !== self::MAX_STORE_EXPIRY) {
        throw new GrantParticipationException('Cleanup requires a durable field scope.');
      }
      $this->assertGrantScope($grant, $marker['value']);
    }
    else {
      $this->assertEnrolledGrant($grant);
      if ($operation === 'mint' && $grant->gateMethod === NULL) {
        throw new GrantParticipationException('A qualified grant method is required.');
      }
    }

    $manager = $this->database->transactionManager();
    $client = $this->database->getClientConnection();
    if (!$manager instanceof TransactionManagerBase || !$client instanceof \PDO) {
      throw new GrantParticipationException('The native transaction manager is unavailable.');
    }
    if ($this->nativeTransactionState($client) !== $nested) {
      throw new GrantParticipationException('The native transaction state does not match the requested scope.');
    }

    // The participant owns authority and resource locks. File Gate alone
    // owns completion of this root or savepoint, including host writes.
    $boundary = $this->database->startTransaction();
    $stack = array_keys($this->transactionStack($manager));
    $called = FALSE;
    $invalid = FALSE;
    $result = NULL;
    $callbacks = NULL;
    $callback_property = new \ReflectionProperty(TransactionManagerBase::class, 'postTransactionCallbacks');
    try {
      $callbacks = $callback_property->getValue($manager);
      $apply = function () use ($effect, $grant, $cleanup, $manager, $client, $stack, &$called, &$invalid, &$result): bool {
        if ($called || array_keys($this->transactionStack($manager)) !== $stack || $this->nativeTransactionState($client) !== TRUE) {
          $invalid = TRUE;
          throw new GrantParticipationException('The native effect requires one active host dispatch.');
        }
        $called = TRUE;
        try {
          $result = $effect();
          if ($result && !$cleanup) {
            $this->persistProtection($grant->field);
          }
          return $result;
        }
        catch (\Throwable $error) {
          $invalid = TRUE;
          throw $error;
        }
      };
      if ($cleanup) {
        $apply();
      }
      else {
        $participant->participate($operation, $grant, $this->database, $apply, $nested);
      }
      if (!$called || $invalid || $result === NULL
        || array_keys($this->transactionStack($manager)) !== $stack
        || $this->nativeTransactionState($client) !== TRUE
        || $callback_property->getValue($manager) !== $callbacks) {
        throw new GrantParticipationException('The native grant operation was not acknowledged.');
      }
      if (!$result) {
        $boundary->rollBack();
        return FALSE;
      }
      if ($verify !== NULL && !$verify()) {
        throw new GrantParticipationException('The native operation did not survive participation.');
      }
      $boundary->commitOrRelease();
      unset($boundary);
      if (!$nested && !$this->nativeCommitSucceeded($manager, $client)) {
        throw new GrantParticipationException('The native grant commit could not be verified.');
      }
      return TRUE;
    }
    catch (\Throwable) {
      if (isset($boundary)) {
        $active = array_keys($this->transactionStack($manager));
        if (array_slice($active, 0, count($stack)) === $stack) {
          if ($callbacks !== NULL) {
            // Refused deferred work must not run when this scope ends.
            $callback_property->setValue($manager, $callbacks);
          }
          if ($this->nativeTransactionState($client) === FALSE) {
            $manager->voidClientTransaction();
          }
          else {
            $this->rollbackBoundary($manager, $stack, $boundary);
          }
        }
      }
      throw new GrantParticipationException('The host could not complete the native grant operation.');
    }
  }

  /**
   * Checks the client and core state after the root transaction handle ends.
   */
  private function nativeCommitSucceeded(TransactionManagerBase $manager, \PDO $client): bool {
    // Drupal's transaction-end callback reports TRUE even for an implicit
    // commit. Only a native committed state acknowledges work.
    $state = (new \ReflectionProperty(TransactionManagerBase::class, 'connectionTransactionState'))->getValue($manager);
    return $state === ClientConnectionTransactionState::Committed && $this->nativeTransactionState($client) === FALSE;
  }

  /**
   * Returns whether the native connection is active, or NULL when unproven.
   */
  private function nativeTransactionState(\PDO $client): ?bool {
    if (PHP_VERSION_ID >= 80400 || $client::class !== LegacySqlitePdoConnection::class) {
      return $client->inTransaction();
    }

    // Drupal's legacy SQLite connection opens its root with SQL. PHP 8.3
    // only tracks transactions opened through PDO itself. SQLite
    // refuses a new BEGIN while a root is active. On an idle connection the
    // deferred probe starts an empty transaction, which we roll back.
    try {
      if ($client->exec('BEGIN DEFERRED TRANSACTION') !== FALSE) {
        return $client->rollBack() ? FALSE : NULL;
      }
      $error = $client->errorInfo();
    }
    catch (\PDOException $exception) {
      $error = $exception->errorInfo;
    }
    return $error === ['HY000', 1, 'cannot start a transaction within a transaction'] ? TRUE : NULL;
  }

  /**
   * Identifies live transaction scopes by ID rather than reusable names.
   *
   * @return array<string, \Drupal\Core\Database\Transaction\StackItem>
   *   The exact native root and savepoint stack.
   */
  private function transactionStack(TransactionManagerBase $manager): array {
    return (new \ReflectionMethod(TransactionManagerBase::class, 'stack'))->invoke($manager);
  }

  /**
   * Rolls back this operation, including any savepoint left by the adapter.
   *
   * @param \Drupal\Core\Database\Transaction\TransactionManagerBase $manager
   *   The native transaction manager.
   * @param list<string> $expected
   *   The original transaction stack IDs, through the operation boundary.
   * @param \Drupal\Core\Database\Transaction $boundary
   *   This operation's root or savepoint.
   */
  private function rollbackBoundary(TransactionManagerBase $manager, array $expected, Transaction $boundary): void {
    $stack = $this->transactionStack($manager);
    if (array_slice(array_keys($stack), 0, count($expected)) !== $expected) {
      return;
    }
    foreach (array_reverse(array_slice($stack, count($expected), preserve_keys: TRUE), preserve_keys: TRUE) as $id => $item) {
      $manager->rollback($item->name, $id);
    }
    $boundary->rollBack();
  }

  /**
   * Proves enrolled grant state uses the qualified native connection.
   *
   * Enrolled state lives in File Gate's own tables on the File Gate
   * connection. The per-grant lock must use that connection too, and on
   * MySQL every table that an enrolled operation writes must be transactional.
   */
  public function assertNativeStorage(): void {
    try {
      $lock = $this->lock;
      // This exact core proxy is generated when the service container boots.
      if ($lock::class === 'Drupal\\Core\\ProxyClass\\Lock\\DatabaseLockBackend') {
        $lock = (new \ReflectionMethod($lock, 'lazyLoadItself'))->invoke($lock);
      }
      if ($lock::class !== DatabaseLockBackend::class
        || (new \ReflectionProperty(DatabaseLockBackend::class, 'database'))->getValue($lock) !== $this->database) {
        throw new GrantParticipationException('The per-grant lock must use the native grant connection.');
      }
      $driver = $this->database->databaseType();
      if (!in_array($driver, ['sqlite', 'pgsql', 'mysql'], TRUE)
        || !$this->store->tablesExist()
        || !$this->database->schema()->tableExists('semaphore')) {
        throw new GrantParticipationException('The grant database or required storage tables are unavailable.');
      }
      if ($driver === 'mysql') {
        $tables = [...array_keys(EnrolledGrantStore::schema()), 'semaphore'];
        // Adoption deletes rows an earlier release wrote, in the same root.
        if ($this->store->legacyTableExists()) {
          $tables[] = EnrolledGrantStore::LEGACY_TABLE;
        }
        $options = $this->database->getConnectionOptions();
        foreach ($tables as $table) {
          $engine = $this->database->query('SELECT ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA = :schema AND TABLE_NAME = :table', [
            ':schema' => $options['database'],
            ':table' => $this->database->getPrefix() . $table,
          ])->fetchField();
          if ($engine !== 'InnoDB') {
            throw new GrantParticipationException('The native grant storage is not transactional.');
          }
        }
      }
    }
    catch (GrantParticipationException $exception) {
      throw $exception;
    }
    catch (\Throwable) {
      throw new GrantParticipationException('The active grant stores could not be qualified.');
    }
  }

  /**
   * Keeps the field fail closed after an enrollment change.
   *
   * The first marker for a field also adopts the field's rows that an earlier
   * release left in the key/value store, in the same transaction.
   */
  private function persistProtection(string $field): void {
    $scope = $this->qualifiedScope($field);
    if ($scope === NULL) {
      throw new GrantParticipationException('The durable field protection could not be verified.');
    }
    if ($this->store->marker($field, TRUE) === NULL) {
      $this->store->insertMarker($field, $scope);
      $this->store->adoptField($field);
    }
    if (($this->store->marker($field, TRUE)['value'] ?? NULL) !== $scope) {
      throw new GrantParticipationException('The durable field protection could not be verified.');
    }
  }

  /**
   * Returns the qualified named class and exact gate method for a field.
   *
   * @return array{class: string, method: string}|null
   *   The scope, or NULL when it is missing or unsupported.
   */
  private function qualifiedScope(string $field): ?array {
    $scope = $this->enrollment()[$field] ?? NULL;
    if (is_string($scope)) {
      $scope = ['class' => $scope, 'method' => 'signed_url'];
    }
    $class = $scope['class'] ?? NULL;
    $method = $scope['method'] ?? NULL;
    if (!is_string($class) || $class === '' || !is_string($method) || !isset(self::METHOD_CLASSES[$method])) {
      return NULL;
    }
    return ['class' => $class, 'method' => $method];
  }

  /**
   * Returns enrollment as configured in trusted server settings.
   */
  private function enrollment(): array {
    $enrollment = Settings::get(self::SETTINGS_KEY, []);
    if (!is_array($enrollment)) {
      throw new GrantParticipationException('Grant enrollment must map fields to named grant classes.');
    }
    return $enrollment;
  }

}
