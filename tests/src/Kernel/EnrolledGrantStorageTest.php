<?php

declare(strict_types=1);

namespace Drupal\Tests\file_gate\Kernel;

use Drupal\Core\DependencyInjection\ContainerBuilder;
use Drupal\Core\File\FileSystemInterface;
use Drupal\Core\KeyValueStore\DatabaseStorageExpirable;
use Drupal\Core\KeyValueStore\KeyValueStoreExpirableInterface;
use Drupal\Core\Lock\DatabaseLockBackend;
use Drupal\Core\StreamWrapper\PrivateStream;
use Drupal\Core\StreamWrapper\StreamWrapperInterface;
use Drupal\Core\Utility\UpdateException;
use Drupal\KernelTests\KernelTestBase;
use Drupal\Tests\file_gate\AdvanceableTime;
use Drupal\entity_test\Entity\EntityTest;
use Drupal\field\Entity\FieldConfig;
use Drupal\field\Entity\FieldStorageConfig;
use Drupal\file\Entity\File;
use Drupal\file_gate\Controller\DownloadController;
use Drupal\file_gate\Controller\MintController;
use Drupal\file_gate\Controller\RevokeController;
use Drupal\file_gate\Exception\GrantParticipationException;
use Drupal\file_gate\Service\EnrolledGrantStore;
use Drupal\file_gate\Service\GrantInventory;
use Drupal\file_gate\Service\GrantParticipation;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Symfony\Component\DependencyInjection\Reference;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;

/**
 * Verifies enrolled grant state lives in File Gate tables.
 *
 * Each test names the failure it guards against. The suite runs on SQLite,
 * MySQL and PostgreSQL through the CI matrix.
 */
#[Group('file_gate')]
#[RunTestsInSeparateProcesses]
final class EnrolledGrantStorageTest extends KernelTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['system', 'user', 'field', 'file', 'file_gate', 'entity_test'];

  private const FIELD = 'entity_test.field_gated';
  private const SECRET = 'file-gate-fixture-secret';
  private const GRANT_CLASS = 'fixture';
  private const TTL = 3600;

  /**
   * The key/value collections that held enrolled state before this release.
   */
  private const LEGACY_COLLECTIONS = [
    GrantInventory::META_COLLECTION,
    GrantInventory::REDEMPTION_COLLECTION,
    GrantInventory::KILL_EXPIRY_COLLECTION,
    GrantInventory::PRIMARY_FIELDS_COLLECTION,
  ];

  /**
   * The participant fixture.
   */
  private TestGrantParticipant $participant;

  /**
   * {@inheritdoc}
   */
  public function register(ContainerBuilder $container): void {
    parent::register($container);
    $container->getDefinition('datetime.time')->setClass(AdvanceableTime::class);
    $container->register('lock', DatabaseLockBackend::class)->addArgument(new Reference('database'));
    $container->register('file_gate.grant_participant', TestGrantParticipant::class);
    $container->register('stream_wrapper.private', PrivateStream::class)
      ->addTag('stream_wrapper', ['scheme' => 'private']);
  }

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    AdvanceableTime::$offset = 0;
    $this->installEntitySchema('user');
    $this->installEntitySchema('file');
    $this->installEntitySchema('entity_test');
    $this->installSchema('file', ['file_usage']);
    $this->installConfig(['field', 'file', 'file_gate']);
    $this->setSetting('file_private_path', $this->siteDirectory . '/private');
    $this->container->get('stream_wrapper_manager')
      ->registerWrapper('private', PrivateStream::class, StreamWrapperInterface::WRITE_VISIBLE);
    $this->setSetting('file_gate.secrets', [self::GRANT_CLASS => self::SECRET]);
    $this->config('file_gate.settings')
      ->set('secret_scopes', [self::GRANT_CLASS => [self::FIELD]])
      ->save();

    $database = $this->container->get('database');
    $database->schema()->createTable('key_value_expire', DatabaseStorageExpirable::schemaDefinition());
    $this->installSchema('file_gate', array_keys(EnrolledGrantStore::schema()));
    $lock = $this->container->get('lock');
    $lock->acquire('test-grant-schema');
    $lock->release('test-grant-schema');
    $database->schema()->createTable('file_gate_test_host', [
      'fields' => [
        'operation' => ['type' => 'varchar_ascii', 'length' => 24, 'not null' => TRUE],
        'jti' => ['type' => 'varchar_ascii', 'length' => 128, 'not null' => TRUE],
      ],
    ]);
    $this->participant = $this->container->get('file_gate.grant_participant');
    $this->container->get('module_handler')->loadInclude('file_gate', 'install');
    $this->container->get('module_handler')->loadInclude('file_gate', 'module');
  }

  /**
   * Fails if enrolled mint, consume or revoke still writes key/value rows.
   */
  public function testEnrolledLifecycleUsesFileGateTables(): void {
    $this->enroll();
    $query = $this->mintQuery($this->file());
    $grant = $this->participant->seen;
    $this->assertSame(1, $this->rows(EnrolledGrantStore::FIELD_TABLE));
    $this->assertSame(1, $this->rows(EnrolledGrantStore::GRANT_TABLE));
    $this->assertSame(0, $this->store()->counter($grant->jti)['value']);
    $this->assertTrue($this->inventory()->scopedState($grant)->enrolledMint);

    $this->assertSame(200, $this->download($query)->getStatusCode());
    $this->assertSame(1, $this->store()->counter($grant->jti)['value']);

    $this->assertSame(204, $this->revoke($grant->jti)->getStatusCode());
    $this->assertSame(0, $this->rows(EnrolledGrantStore::GRANT_TABLE));
    $this->assertSame(PHP_INT_MAX, $this->store()->counter($grant->jti)['value']);
    $kill = $this->store()->killMark($grant->jti);
    $this->assertGreaterThanOrEqual($grant->expiresAt + GrantInventory::KILL_MARGIN, $kill['value']['expires_at']);
    $this->assertSame($grant->coordinates(), $kill['value']['grant']);
    $this->assertDownloadDenied($query);

    foreach (self::LEGACY_COLLECTIONS as $collection) {
      $this->assertSame(0, $this->legacyRows($collection), $collection);
    }
  }

  /**
   * Fails if expiry is ignored or cron deletes a kill before its horizon.
   */
  public function testExpiryAndGarbageCollection(): void {
    $this->enroll();
    $file = $this->file();
    $live = $this->mintQuery($file);
    $live_grant = $this->participant->seen;
    $this->mintQuery($file);
    $killed = $this->participant->seen;
    $this->assertSame(204, $this->revoke($killed->jti)->getStatusCode());

    $this->runCron();
    $this->assertSame(1, $this->rows(EnrolledGrantStore::GRANT_TABLE));
    $this->assertSame(2, $this->rows(EnrolledGrantStore::USE_TABLE));
    $this->assertSame(1, $this->rows(EnrolledGrantStore::KILL_TABLE));

    // Past the signed expiry: the grant is refused and its rows can go, but
    // the kill must stay until its own horizon.
    AdvanceableTime::$offset = self::TTL + 1;
    $this->assertDownloadDenied($live);
    $this->assertSame([], $this->inventory()->scopedGrants(self::FIELD));
    $this->runCron();
    $this->assertSame(0, $this->rows(EnrolledGrantStore::GRANT_TABLE));
    $this->assertNull($this->store()->counter($live_grant->jti));
    $this->assertSame(1, $this->rows(EnrolledGrantStore::USE_TABLE));
    $this->assertTrue($this->inventory()->scopedState($killed)->killed);

    AdvanceableTime::$offset = self::TTL + GrantInventory::DEFAULT_KILL_TTL + 1;
    $this->runCron();
    $this->assertSame(0, $this->rows(EnrolledGrantStore::USE_TABLE));
    $this->assertSame(0, $this->rows(EnrolledGrantStore::KILL_TABLE));
    // Markers never expire.
    $this->assertSame(1, $this->rows(EnrolledGrantStore::FIELD_TABLE));
  }

  /**
   * Fails if a stale reader can spend a use another request already spent.
   *
   * Two requests that both read a counter before either writes would each
   * redeem a one-time grant. The counter write is conditional on the value
   * read, so the second write must fail even if the semaphore let it in.
   */
  public function testConcurrentConsumeCannotOverRedeem(): void {
    $this->enroll();
    $query = $this->mintQuery($this->file(1));
    $grant = $this->participant->seen;
    $stale = $this->store()->counter($grant->jti);
    $this->assertSame(0, $stale['value']);

    $this->assertSame(200, $this->download($query)->getStatusCode());
    $database = $this->container->get('database');
    $transaction = $database->startTransaction();
    try {
      $this->store()->advanceCounter($grant->jti, $stale, 1, $grant->expiresAt);
      $this->fail('A stale counter read spent a second use.');
    }
    catch (GrantParticipationException) {
      $transaction->rollBack();
    }
    unset($transaction);
    $this->assertSame(1, $this->store()->counter($grant->jti)['value']);
    $this->assertDownloadDenied($query);
  }

  /**
   * Fails if a counter can decrease or a kill horizon can shrink.
   */
  public function testMonotonicInvariantsAreEnforced(): void {
    $this->enroll();
    $this->mintQuery($this->file());
    $grant = $this->participant->seen;
    $this->assertSame(204, $this->revoke($grant->jti)->getStatusCode());
    $kill = $this->store()->killMark($grant->jti);

    try {
      $this->store()->advanceCounter($grant->jti, $this->store()->counter($grant->jti), 0, $grant->expiresAt);
      $this->fail('A grant counter decreased.');
    }
    catch (GrantParticipationException) {
      $this->assertSame(PHP_INT_MAX, $this->store()->counter($grant->jti)['value']);
    }
    try {
      $this->store()->writeKill($grant->jti, $grant->coordinates(), $kill['value']['expires_at'] - 1, TRUE);
      $this->fail('A kill horizon was shortened.');
    }
    catch (GrantParticipationException) {
      $this->assertSame($kill, $this->store()->killMark($grant->jti));
    }
    // A repeat revoke in a host root keeps or extends the horizon.
    $root = $this->container->get('database')->startTransaction();
    $repeat = $this->inventory()->revokeScoped($grant);
    $root->commitOrRelease();
    $this->assertGreaterThanOrEqual($kill['value']['expires_at'], $repeat->killExpiresAt);
    $this->assertSame($repeat->killExpiresAt, $this->store()->killMark($grant->jti)['value']['expires_at']);
  }

  /**
   * Fails if the update loses enrolled state or a kill resurrects after it.
   */
  public function testUpdateMovesEnrolledStateAndIsIdempotent(): void {
    $this->enroll();
    $file = $this->file();
    $live = $this->mintQuery($file);
    $live_grant = $this->participant->seen;
    $this->assertSame(200, $this->download($live)->getStatusCode());
    $dead = $this->mintQuery($file);
    $dead_grant = $this->participant->seen;
    $this->assertSame(204, $this->revoke($dead_grant->jti)->getStatusCode());
    $ordinary = $this->ordinaryLegacyRows();
    $this->demoteToLegacy();

    $database = $this->container->get('database');
    foreach (array_keys(EnrolledGrantStore::schema()) as $table) {
      $database->schema()->dropTable($table);
    }
    $this->assertStringContainsString('1 field markers, 1 grant records, 1 kill marks', file_gate_update_10003());
    $this->assertStringContainsString('0 field markers, 0 grant records, 0 kill marks', file_gate_update_10003());

    // Only enrolled rows moved; ordinary key/value state stayed.
    $this->assertSame($ordinary, $this->ordinaryLegacyRows());
    foreach ([GrantInventory::META_COLLECTION, GrantInventory::PRIMARY_FIELDS_COLLECTION] as $collection) {
      $this->assertSame(0, $this->legacyRows($collection), $collection);
    }
    // Remove whatever key/value state is left. The kill must not depend on it.
    foreach (self::LEGACY_COLLECTIONS as $collection) {
      $this->expirable($collection)->deleteAll();
    }

    $this->assertSame(1, $this->inventory()->scopedState($live_grant)->uses);
    $this->assertTrue($this->inventory()->scopedState($dead_grant)->killed);
    $this->assertDownloadDenied($dead);
    $this->assertSame(200, $this->download($live)->getStatusCode());
    $this->assertDownloadDenied($live);

    // Unenrolling keeps the field protected by the moved marker.
    $this->setSetting('file_gate.transactional_grant_fields', []);
    $this->assertTrue($this->container->get('file_gate.grant_participation')->protectsField(self::FIELD));
  }

  /**
   * Fails if the update accepts a source that disagrees with its destination.
   */
  public function testUpdateRefusesDisagreementAndRollsBack(): void {
    $this->enroll();
    $this->mintQuery($this->file());
    $grant = $this->participant->seen;
    $this->demoteToLegacy();
    $before = $this->legacySnapshot();

    // A destination row for the same jti that names another file.
    $this->container->get('database')->insert(EnrolledGrantStore::GRANT_TABLE)->fields([
      'jti' => $grant->jti,
      'field' => self::FIELD,
      'file_uuid' => 'another-file',
      'grant_class' => self::GRANT_CLASS,
      'method' => 'signed_url',
      'exp' => $grant->expiresAt,
      'max_uses' => $grant->maxUses,
      'expire' => $grant->expiresAt,
    ])->execute();
    try {
      file_gate_update_10003();
      $this->fail('The update accepted a disagreeing destination.');
    }
    catch (UpdateException $exception) {
      $this->assertStringContainsString('left it unchanged', $exception->getMessage());
    }
    $this->assertSame($before, $this->legacySnapshot());
    $this->assertSame(0, $this->rows(EnrolledGrantStore::FIELD_TABLE));
    $this->assertSame(0, $this->rows(EnrolledGrantStore::USE_TABLE));

    // After the operator resolves the conflict, a rerun moves everything.
    $this->container->get('database')->delete(EnrolledGrantStore::GRANT_TABLE)->execute();
    file_gate_update_10003();
    $this->assertSame(0, $this->legacyRows(GrantInventory::META_COLLECTION));
    $this->assertSame(1, $this->rows(EnrolledGrantStore::FIELD_TABLE));
    $this->assertTrue($this->inventory()->scopedState($grant)->metadataPresent);
  }

  /**
   * Fails if the update leaves an enrolled record behind without a marker.
   */
  public function testUpdateRefusesEnrolledRecordWithoutMarker(): void {
    $this->enroll();
    $this->mintQuery($this->file());
    $this->demoteToLegacy();
    $this->expirable(GrantInventory::PRIMARY_FIELDS_COLLECTION)->deleteAll();
    $before = $this->legacySnapshot();

    $this->expectException(UpdateException::class);
    try {
      file_gate_update_10003();
    }
    finally {
      $this->assertSame($before, $this->legacySnapshot());
      $this->assertSame(0, $this->rows(EnrolledGrantStore::GRANT_TABLE));
    }
  }

  /**
   * Fails if an ordinary field starts using the enrolled tables.
   */
  public function testUnenrolledFieldIsUnaffected(): void {
    $query = $this->mintQuery($this->file());
    $this->assertSame(200, $this->download($query)->getStatusCode());
    $this->assertSame(1, $this->legacyRows(GrantInventory::META_COLLECTION));
    $this->assertSame(1, $this->legacyRows(GrantInventory::REDEMPTION_COLLECTION));
    $this->assertSame(204, $this->revoke($query['jti'])->getStatusCode());
    $this->assertSame(1, $this->legacyRows(GrantInventory::KILL_EXPIRY_COLLECTION));
    $this->assertDownloadDenied($query);
    foreach (array_keys(EnrolledGrantStore::schema()) as $table) {
      $this->assertSame(0, $this->rows($table), $table);
    }
    $this->assertFalse($this->container->get('file_gate.grant_participation')->protectsField(self::FIELD));
    $this->assertNull($this->participant->seen);
  }

  /**
   * Rewrites dedicated enrolled state as the previous release stored it.
   */
  private function demoteToLegacy(): void {
    $database = $this->container->get('database');
    $now = $this->container->get('datetime.time')->getRequestTime();
    foreach ($database->select(EnrolledGrantStore::FIELD_TABLE, 't')->fields('t')->execute() as $row) {
      $this->expirable(GrantInventory::PRIMARY_FIELDS_COLLECTION)->setWithExpire($row->field, [
        'class' => $row->grant_class,
        'method' => $row->method,
      ], GrantParticipation::MAX_STORE_EXPIRY - $now);
    }
    $store = $this->store();
    foreach ($store->primaries(self::FIELD) as $jti => $row) {
      $this->expirable(GrantInventory::META_COLLECTION)->setWithExpire($jti, $row['value'], $row['expires'] - $now);
    }
    foreach ($database->select(EnrolledGrantStore::USE_TABLE, 't')->fields('t')->execute() as $row) {
      $this->expirable(GrantInventory::REDEMPTION_COLLECTION)->setWithExpire($row->jti, (int) $row->uses, (int) $row->expire - $now);
      $kill = $store->killMark($row->jti);
      if ($kill !== NULL) {
        $this->expirable(GrantInventory::KILL_EXPIRY_COLLECTION)->setWithExpire($row->jti, $kill['value'], $kill['expires'] - $now);
      }
    }
    foreach (array_keys(EnrolledGrantStore::schema()) as $table) {
      $database->delete($table)->execute();
    }
  }

  /**
   * Returns ordinary key/value rows the update must not touch.
   *
   * @return array<string, mixed>
   *   Rows keyed by collection and name.
   */
  private function ordinaryLegacyRows(): array {
    $this->expirable(GrantInventory::REDEMPTION_COLLECTION)->setWithExpire('ordinary-jti', PHP_INT_MAX, 7200);
    $this->expirable(GrantInventory::KILL_EXPIRY_COLLECTION)->setWithExpire('ordinary-jti', 7200, 7200);
    return [
      'counter' => $this->expirable(GrantInventory::REDEMPTION_COLLECTION)->get('ordinary-jti'),
      'kill' => $this->expirable(GrantInventory::KILL_EXPIRY_COLLECTION)->get('ordinary-jti'),
    ];
  }

  /**
   * Returns every key/value row of the enrolled collections.
   *
   * @return list<array<string, mixed>>
   *   Rows, ordered.
   */
  private function legacySnapshot(): array {
    return array_map(static fn (object $row): array => (array) $row, $this->container->get('database')
      ->select('key_value_expire', 'k')
      ->fields('k', ['collection', 'name', 'value', 'expire'])
      ->condition('collection', self::LEGACY_COLLECTIONS, 'IN')
      ->orderBy('collection')
      ->orderBy('name')
      ->execute()
      ->fetchAll());
  }

  /**
   * Returns the expirable key/value store for a collection.
   */
  private function expirable(string $collection): KeyValueStoreExpirableInterface {
    /** @var \Drupal\Core\KeyValueStore\KeyValueStoreExpirableInterface $store */
    $store = $this->container->get('keyvalue.expirable')->get($collection);
    return $store;
  }

  /**
   * Runs this module's cron hook through the module handler.
   */
  private function runCron(): void {
    $this->container->get('module_handler')->invoke('file_gate', 'cron');
  }

  /**
   * Enrolls the fixture field.
   */
  private function enroll(): void {
    $this->setSetting('file_gate.transactional_grant_fields', [self::FIELD => self::GRANT_CLASS]);
  }

  /**
   * Counts rows in a table.
   */
  private function rows(string $table): int {
    return (int) $this->container->get('database')->select($table)->countQuery()->execute()->fetchField();
  }

  /**
   * Counts key/value rows in one collection.
   */
  private function legacyRows(string $collection): int {
    return (int) $this->container->get('database')->select('key_value_expire', 'k')
      ->condition('collection', $collection)
      ->countQuery()
      ->execute()
      ->fetchField();
  }

  /**
   * Builds a private file with one gated reference.
   */
  private function file(int $max = 2): File {
    if (FieldStorageConfig::loadByName('entity_test', 'field_gated') === NULL) {
      FieldStorageConfig::create([
        'entity_type' => 'entity_test',
        'field_name' => 'field_gated',
        'type' => 'file',
        'settings' => ['uri_scheme' => 'private'],
      ])
        ->setThirdPartySetting('file_gate', 'gated', TRUE)
        ->setThirdPartySetting('file_gate', 'method', 'signed_url')
        ->setThirdPartySetting('file_gate', 'method_settings', ['max_uses' => $max, 'ttl' => self::TTL])
        ->save();
      FieldConfig::create([
        'entity_type' => 'entity_test',
        'field_name' => 'field_gated',
        'bundle' => 'entity_test',
      ])->save();
    }
    $directory = 'private://fixtures';
    $this->container->get('file_system')->prepareDirectory($directory, FileSystemInterface::CREATE_DIRECTORY);
    $uri = $directory . '/sample.pdf';
    file_put_contents($uri, 'synthetic file bytes');
    $file = File::create(['uri' => $uri, 'status' => 1]);
    $file->save();
    $host = EntityTest::create(['name' => 'fixture', 'field_gated' => ['target_id' => $file->id()]]);
    $host->save();
    $this->container->get('file.usage')->add($file, 'file', 'entity_test', (string) $host->id());
    return $file;
  }

  /**
   * Returns the signed query after a successful mint.
   */
  private function mintQuery(File $file): array {
    $response = MintController::create($this->container)->mint($this->secretRequest('mint', ['file' => $file->uuid()]));
    $this->assertSame(200, $response->getStatusCode(), (string) $response->getContent());
    $path = json_decode((string) $response->getContent(), TRUE, 512, JSON_THROW_ON_ERROR)['path'];
    parse_str((string) parse_url($path, PHP_URL_QUERY), $query);
    return $query;
  }

  /**
   * Redeems a signed query using the normal download controller.
   */
  private function download(array $query): Response {
    return DownloadController::create($this->container)
      ->download(Request::create('/api/file-gate/download', 'GET', $query));
  }

  /**
   * Confirms a denial without accepting a different request failure.
   */
  private function assertDownloadDenied(array $query): void {
    try {
      $this->download($query);
      $this->fail('The credential was redeemed.');
    }
    catch (AccessDeniedHttpException $exception) {
      $this->assertSame(403, $exception->getStatusCode());
    }
  }

  /**
   * Revokes a grant using the normal controller.
   */
  private function revoke(string $jti): Response {
    return RevokeController::create($this->container)->revoke($this->secretRequest('revoke', ['jti' => $jti]));
  }

  /**
   * Builds the authenticated request used for mint and revoke.
   */
  private function secretRequest(string $action, array $payload): Request {
    $request = Request::create('/api/file-gate/' . $action, 'POST', [], [], [], [], json_encode($payload, JSON_THROW_ON_ERROR));
    $request->headers->set('Authorization', 'Basic ' . base64_encode(self::GRANT_CLASS . ':' . self::SECRET));
    return $request;
  }

  /**
   * Returns the production inventory service.
   */
  private function inventory(): GrantInventory {
    return $this->container->get('file_gate.grant_inventory');
  }

  /**
   * Returns the enrolled grant store.
   */
  private function store(): EnrolledGrantStore {
    return $this->container->get('file_gate.enrolled_grant_store');
  }

}
