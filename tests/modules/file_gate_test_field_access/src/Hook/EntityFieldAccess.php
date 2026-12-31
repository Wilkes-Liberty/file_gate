<?php

declare(strict_types=1);

namespace Drupal\file_gate_test_field_access\Hook;

use Drupal\Core\Access\AccessResult;
use Drupal\Core\Access\AccessResultInterface;
use Drupal\Core\Field\FieldDefinitionInterface;
use Drupal\Core\Field\FieldItemListInterface;
use Drupal\Core\Hook\Attribute\Hook;
use Drupal\Core\Session\AccountInterface;

/**
 * Test-only field access: field_gated view requires a named permission.
 */
final class EntityFieldAccess {

  /**
   * Implements hook_entity_field_access().
   */
  #[Hook('entity_field_access')]
  public function access(string $operation, FieldDefinitionInterface $field_definition, AccountInterface $account, ?FieldItemListInterface $items = NULL): AccessResultInterface {
    if ($field_definition->getName() !== 'field_gated' || $operation !== 'view') {
      return AccessResult::neutral();
    }
    // allowedIfHasPermission() is neutral without the permission, which does
    // not deny. Field access ANDs hook results starting from allowed().
    return AccessResult::forbiddenIf(!$account->hasPermission('view gated test field'))
      ->addCacheContexts(['user.permissions']);
  }

}
