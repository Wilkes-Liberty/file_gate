<?php

declare(strict_types=1);

namespace Drupal\file_gate\Hook;

use Drupal\Core\Hook\Attribute\Hook;
use Drupal\Core\Routing\RouteMatchInterface;
use Drupal\Core\StringTranslation\StringTranslationTrait;

/**
 * Help text for File Gate module pages.
 */
final class HelpHook {

  use StringTranslationTrait;

  /**
   * Implements hook_help().
   */
  #[Hook('help')]
  public function help(string $route_name, RouteMatchInterface $route_match): ?string {
    switch ($route_name) {
      case 'help.page.file_gate':
      case 'file_gate.settings_form':
        $output = '';
        $output .= '<p>' . $this->t('File Gate controls access to <em>private://</em> files. It denies the normal <code>/system/files</code> path for files a "gated" field references, and delivers them instead through its own route after a pluggable <em>gate method</em> approves the request.') . '</p>';
        $output .= '<p>' . $this->t('Gating is configured per field: edit a private file or image field and enable "Gate access to these files". Delivery is fully front-end-agnostic — a trusted back end mints a short-lived signed URL (<code>POST /api/file-gate/mint</code>) which the visitor redeems (<code>GET /api/file-gate/download</code>).') . '</p>';
        $output .= '<p>' . $this->t('The signing secret must be injected from the environment in settings.php and is never stored in configuration. While it is unset, every signed-URL and minted-token method fails closed: minting returns HTTP 503 and grant validation fails, so those files stay denied. The authenticated, commerce, and form methods enforce their own gate and do not use the secret.') . '</p>';
        return $output;
    }
    return NULL;
  }

}
