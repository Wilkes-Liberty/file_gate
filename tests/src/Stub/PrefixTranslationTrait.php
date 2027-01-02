<?php

declare(strict_types=1);

namespace Drupal\Tests\file_gate\Stub;

use Drupal\Core\StringTranslation\TranslatableMarkup;
use Drupal\Core\StringTranslation\TranslationInterface;

/**
 * Marks translated visitor copy or substitutes a string for escaping tests.
 */
trait PrefixTranslationTrait {

  /**
   * Builds the translator used by Drupal's t() helper.
   */
  private function prefixTranslation(?string $override = NULL): TranslationInterface {
    $translation = $this->createStub(TranslationInterface::class);
    $translation->method('translateString')->willReturnCallback(
      static fn(TranslatableMarkup $text): string => $override ?? 'XX:' . $text->getUntranslatedString(),
    );
    return $translation;
  }

}
