<?php

declare(strict_types=1);

namespace Drupal\file_gate;

use Drupal\Core\Entity\FieldableEntityInterface;
use Drupal\file\FileInterface;
use Drupal\file\FileReferenceResolver;

/**
 * Resolves file references afresh for every gate decision.
 *
 * Core's resolver keeps each file's references in the memory cache, and the
 * file fields of each bundle in a property, for the life of the process.
 * Attaching a file to another entity, or adding a file field to a bundle,
 * does not clear either. A long-running process (Drush, cron, queue workers,
 * batch) would then decide access on references computed before the change.
 * A gate decision must use the current references, so this resolver clears
 * its memory cache before each lookup and reads the file fields from each
 * entity. The memory cache is a private instance, not the shared
 * cache.memory bin, so core's own lookups keep their cache.
 *
 * @internal
 */
final class FreshFileReferenceResolver extends FileReferenceResolver {

  /**
   * {@inheritdoc}
   */
  public function getReferences(FileInterface $file): \Generator {
    $this->memoryCache->deleteAll();
    return yield from parent::getReferences($file);
  }

  /**
   * {@inheritdoc}
   *
   * The per-bundle list is rebuilt for every entity. An entity object loaded
   * before a file field was added does not list that field, and core would
   * otherwise reuse its list for every entity of the bundle.
   */
  protected function getFileReferenceFields(FieldableEntityInterface $entity): array {
    unset($this->fileFields[$entity->getEntityTypeId()][$entity->bundle()]);
    return parent::getFileReferenceFields($entity);
  }

}
