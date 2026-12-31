<?php

declare(strict_types=1);

namespace Drupal\file_gate\Hook;

use Drupal\Core\Hook\Attribute\Hook;
use Drupal\Core\StringTranslation\StringTranslationTrait;

/**
 * Implements hook_mail().
 *
 * Builds the one-time passcode email for the `otp` gate method. The code
 * itself is passed in params (never stored or logged in plaintext elsewhere).
 */
final class MailHook {

  use StringTranslationTrait;

  /**
   * Implements hook_mail().
   *
   * @param string $key
   *   The mail key.
   * @param array<string, mixed> $message
   *   The message being built.
   * @param array<string, mixed> $params
   *   Parameters supplied by the mail caller.
   */
  #[Hook('mail')]
  public function mail(string $key, array &$message, array $params): void {
    if ($key !== 'otp') {
      return;
    }
    $message['subject'] = $this->t('Your one-time download passcode');
    $message['body'][] = $this->t('Your passcode to download @filename is: @code', [
      '@filename' => $params['filename'] ?? $this->t('your file'),
      '@code' => $params['code'] ?? '',
    ]);
    $message['body'][] = $this->t('It expires in @minutes minutes and can be used once. If you did not request this, you can ignore this email.', [
      '@minutes' => $params['ttl_minutes'] ?? 10,
    ]);
  }

}
