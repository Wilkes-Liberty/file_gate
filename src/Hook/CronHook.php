<?php

declare(strict_types=1);

namespace Drupal\file_gate\Hook;

use Drupal\Core\Hook\Attribute\Hook;
use Drupal\file_gate\Service\EnrolledGrantStore;
use Symfony\Component\DependencyInjection\Attribute\Autowire;

/**
 * Garbage-collects expired enrolled grant records on cron.
 *
 * Deletes expired enrolled grant records, counters and kill horizons in
 * bounded batches. Field protection markers never expire.
 */
final class CronHook {

  /**
   * Constructs the hook class.
   */
  public function __construct(
    #[Autowire(service: 'file_gate.enrolled_grant_store')]
    private readonly EnrolledGrantStore $store,
  ) {}

  /**
   * Implements hook_cron().
   */
  #[Hook('cron')]
  public function cron(): void {
    if ($this->store->tablesExist()) {
      $this->store->garbageCollect();
    }
  }

}
