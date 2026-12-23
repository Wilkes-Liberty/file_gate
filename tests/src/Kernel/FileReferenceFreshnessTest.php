<?php

declare(strict_types=1);

namespace Drupal\Tests\file_gate\Kernel;

use Drupal\Core\File\FileSystemInterface;
use Drupal\Core\StreamWrapper\PrivateStream;
use Drupal\Core\StreamWrapper\StreamWrapperInterface;
use Drupal\KernelTests\KernelTestBase;
use Drupal\Tests\user\Traits\UserCreationTrait;
use Drupal\entity_test\Entity\EntityTest;
use Drupal\field\Entity\FieldConfig;
use Drupal\field\Entity\FieldStorageConfig;
use Drupal\file\Entity\File;
use Drupal\file\FileInterface;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * A gate decision must follow file usage changes within one process.
 */
#[Group('file_gate')]
#[RunTestsInSeparateProcesses]
final class FileReferenceFreshnessTest extends KernelTestBase {

  use UserCreationTrait;

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['system', 'user', 'field', 'file', 'file_gate', 'entity_test'];

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->installEntitySchema('user');
    $this->installEntitySchema('file');
    $this->installEntitySchema('entity_test');
    $this->installSchema('file', ['file_usage']);
    $this->installConfig(['field', 'file', 'file_gate']);
    $this->setSetting('file_private_path', $this->siteDirectory . '/private');
    $this->container->get('stream_wrapper_manager')
      ->registerWrapper('private', PrivateStream::class, StreamWrapperInterface::WRITE_VISIBLE);
    $this->config('file_gate.settings')->set('download_secret', 'freshness-test-secret')->save();
    $this->createFileField('field_gated', TRUE);
    $this->createFileField('field_ungated', FALSE);
    // User 1 is created first so the viewer is an ordinary account.
    $this->createUser();
    $this->setCurrentUser($this->createUser(['view test entity']));
  }

  /**
   * Adds a private file field to the entity_test bundle.
   */
  private function createFileField(string $name, bool $gated): void {
    $storage = FieldStorageConfig::create([
      'entity_type' => 'entity_test',
      'field_name' => $name,
      'type' => 'file',
      'settings' => ['uri_scheme' => 'private'],
    ]);
    if ($gated) {
      $storage->setThirdPartySetting('file_gate', 'gated', TRUE)
        ->setThirdPartySetting('file_gate', 'method', 'signed_url');
    }
    $storage->save();
    FieldConfig::create(['entity_type' => 'entity_test', 'field_name' => $name, 'bundle' => 'entity_test'])->save();
  }

  /**
   * Creates a permanent private file.
   */
  private function privateFile(string $name): FileInterface {
    $directory = 'private://docs';
    \Drupal::service('file_system')->prepareDirectory($directory, FileSystemInterface::CREATE_DIRECTORY);
    $uri = 'private://docs/' . $name;
    file_put_contents($uri, 'BYTES');
    $file = File::create(['uri' => $uri, 'uid' => 1]);
    $file->setPermanent();
    $file->save();
    return $file;
  }

  /**
   * Attaches the file to a new host through the given field.
   */
  private function attach(FileInterface $file, string $field): EntityTest {
    $host = EntityTest::create(['name' => 'host', $field => ['target_id' => $file->id()]]);
    $host->save();
    return $host;
  }

  /**
   * Runs every hook_file_download() implementation the way core does.
   *
   * @return bool
   *   TRUE when the raw /system/files route would serve the file.
   */
  private function rawRouteServes(FileInterface $file): bool {
    $headers = $this->container->get('module_handler')->invokeAll('file_download', [$file->getFileUri()]);
    return !in_array(-1, $headers, TRUE) && $headers !== [];
  }

  /**
   * Ungated reference first, then the same file is attached to a gated field.
   */
  public function testGatedAttachAfterFirstCheckIsDenied(): void {
    $file = $this->privateFile('a.txt');
    $this->attach($file, 'field_ungated');
    $resolver = $this->container->get('file_gate.resolver');

    $this->assertFalse($resolver->isGated($file));
    $this->assertTrue($this->rawRouteServes($file), 'Ungated private file is served by core.');

    // Same process, no cache reset: the file is now on a gated field.
    $this->attach($file, 'field_gated');
    $usage = $this->container->get('file.usage')->listUsage($file);
    $this->assertCount(2, $usage['file']['entity_test']);

    $this->assertFalse($this->rawRouteServes($file), 'Raw route denies once gated.');
    $this->assertTrue($resolver->isGated($file), 'Gated attach is seen by the resolver.');
  }

  /**
   * First check before any reference; the owner then attaches to a gated field.
   */
  public function testUnreferencedThenGatedIsDenied(): void {
    $file = $this->privateFile('b.txt');
    $resolver = $this->container->get('file_gate.resolver');
    $this->assertFalse($resolver->isGated($file));
    $this->attach($file, 'field_gated');
    $this->assertFalse($this->rawRouteServes($file), 'Raw route denies once gated.');
    $this->assertTrue($resolver->isGated($file), 'Gated attach is seen by the resolver.');
  }

  /**
   * A gated file field added to the bundle in the same process is seen.
   */
  public function testFieldAddedAfterFirstCheckIsSeen(): void {
    $file = $this->privateFile('d.txt');
    $this->attach($file, 'field_ungated');
    $resolver = $this->container->get('file_gate.resolver');
    $this->assertFalse($resolver->isGated($file));

    $this->createFileField('field_late', TRUE);
    $this->attach($file, 'field_late');
    $this->assertFalse($this->rawRouteServes($file), 'Raw route denies once gated.');
    $this->assertTrue($resolver->isGated($file), 'The new gated field is seen by the resolver.');
  }

  /**
   * Removing the gated reference stops gating (reverse direction).
   */
  public function testGatedDetachIsSeen(): void {
    $file = $this->privateFile('c.txt');
    $this->attach($file, 'field_ungated');
    $gated = $this->attach($file, 'field_gated');
    $resolver = $this->container->get('file_gate.resolver');
    $this->assertTrue($resolver->isGated($file));
    $gated->set('field_gated', [])->save();
    $this->assertFalse($resolver->isGated($file), 'Detach from the gated field is seen.');
  }

}
