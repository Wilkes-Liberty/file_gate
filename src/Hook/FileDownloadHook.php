<?php

declare(strict_types=1);

namespace Drupal\file_gate\Hook;

use Drupal\Core\Hook\Attribute\Hook;
use Drupal\Core\Session\AccountInterface;
use Drupal\Core\StreamWrapper\StreamWrapperManagerInterface;
use Drupal\file\FileRepositoryInterface;
use Drupal\file_gate\FileGateResolver;
use Symfony\Component\DependencyInjection\Attribute\Autowire;

/**
 * Implements hook_file_download().
 *
 * Denies the raw /system/files path for gated private files; this hook never
 * grants access. Returning -1 vetoes core's permissive private-file access.
 */
final class FileDownloadHook {

  /**
   * Constructs the hook class.
   */
  public function __construct(
    private readonly StreamWrapperManagerInterface $streamWrapperManager,
    private readonly FileRepositoryInterface $fileRepository,
    #[Autowire(service: 'file_gate.resolver')]
    private readonly FileGateResolver $resolver,
    #[Autowire(service: 'current_user')]
    private readonly AccountInterface $currentUser,
  ) {}

  /**
   * Implements hook_file_download().
   *
   * @return int|null
   *   -1 to deny, or NULL to leave the decision to other implementations.
   *   This hook never returns headers: delivery is only on File Gate's route.
   */
  #[Hook('file_download')]
  public function download(string $uri): ?int {
    // Only private-scheme files are gateable. Anything else is never our
    // concern.
    if ($this->streamWrapperManager->getScheme($uri) !== 'private') {
      return NULL;
    }

    $file = $this->fileRepository->loadByUri($uri);
    if ($file === NULL) {
      return NULL;
    }

    // Not referenced by a gated field ⇒ leave it to core (this preserves access
    // to ungated private files, e.g. profile documents).
    if (!$this->resolver->isGated($file)) {
      return NULL;
    }

    // A protected field with no qualified gate must stay closed on the raw
    // route, even when another hook would allow a general bypass permission.
    if (!$this->currentUser->hasPermission('bypass file gate')
      || ($this->resolver->hasProtectedField($file) && $this->resolver->getGateForFile($file) === NULL)) {
      return -1;
    }

    return NULL;
  }

}
