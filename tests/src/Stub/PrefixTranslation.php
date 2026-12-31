<?php

declare(strict_types=1);

namespace Drupal\Tests\file_gate\Stub;

use Drupal\Core\StringTranslation\PluralTranslatableMarkup;
use Drupal\Core\StringTranslation\TranslatableMarkup;
use Drupal\Core\StringTranslation\TranslationInterface;

/**
 * Test translator that prefixes (or overrides) every string.
 *
 * A missing t() call is obvious: the unprefixed source string remains.
 */
final class PrefixTranslation implements TranslationInterface {

  /**
   * Constructs the test translator.
   *
   * @param string $prefix
   *   Prepended to every translated string when $override is NULL.
   * @param string|null $override
   *   When set, every translateString() returns this value instead.
   */
  public function __construct(
    private readonly string $prefix = 'XX:',
    private readonly ?string $override = NULL,
  ) {}

  /**
   * {@inheritdoc}
   */
  public function translate($string, array $args = [], array $options = []) {
    return new TranslatableMarkup($string, $args, $options, $this);
  }

  /**
   * {@inheritdoc}
   */
  public function translateString(TranslatableMarkup $translated_string) {
    if ($this->override !== NULL) {
      return $this->override;
    }
    return $this->prefix . $translated_string->getUntranslatedString();
  }

  /**
   * {@inheritdoc}
   */
  public function formatPlural($count, $singular, $plural, array $args = [], array $options = []) {
    return new PluralTranslatableMarkup($count, $singular, $plural, $args, $options, $this);
  }

}
