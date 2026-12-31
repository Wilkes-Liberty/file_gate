<?php

declare(strict_types=1);

namespace Drupal\Tests\file_gate\Stub;

use Drupal\Component\Gettext\PoItem;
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

  /**
   * {@inheritdoc}
   */
  public function selectPluralForm(int|float $count, string $string, ?string $langcode = NULL): string {
    if ($this->override !== NULL) {
      return $this->override;
    }
    // Drupal 11.5 added this to TranslationInterface. 11.4 still constructs
    // this stub; the extra method is unused there.
    $forms = explode(PoItem::DELIMITER, $string);
    if ($count == 1 || count($forms) === 1) {
      return $this->prefix . $forms[0];
    }
    return $this->prefix . ($forms[1] ?? $forms[0]);
  }

}
