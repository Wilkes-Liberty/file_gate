<?php

declare(strict_types=1);

namespace Drupal\Tests\file_gate\Unit;

use Drupal\Core\Language\Language;
use Drupal\Core\Language\LanguageManagerInterface;
use Drupal\Core\StringTranslation\TranslatableMarkup;
use Drupal\Core\StringTranslation\TranslationInterface;
use Drupal\Tests\UnitTestCase;
use Drupal\file_gate\EventSubscriber\DownloadDeniedSubscriber;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\ExceptionEvent;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\HttpKernel\HttpKernelInterface;

/**
 * Tests the themeless download 403 follows the interface language.
 */
#[Group('file_gate')]
final class DownloadDeniedSubscriberTest extends UnitTestCase {

  /**
   * Visible copy goes through t() and html lang follows the interface language.
   */
  public function testDeniedPageUsesInterfaceLanguageAndTranslatedCopy(): void {
    $html = $this->renderDenied('fr');

    $this->assertStringContainsString('lang="fr"', $html);
    $this->assertStringContainsString('<h1>XX:This download link is no longer valid</h1>', $html);
    $this->assertStringContainsString('<p>XX:The link may have expired or already been used. Request a new link and try again.</p>', $html);
    $this->assertStringNotContainsString('misc/drupal.js', $html);
    $this->assertStringNotContainsString('drupalSettings', $html);
  }

  /**
   * Translator-supplied markup is escaped: the 403 stays fail-closed HTML.
   */
  public function testDeniedPageEscapesTranslatedCopy(): void {
    $html = $this->renderDenied('en', '<img src=x onerror=alert(1)>');

    $this->assertStringNotContainsString('<img src=x onerror=alert(1)>', $html);
    $this->assertStringContainsString('&lt;img src=x onerror=alert(1)&gt;', $html);
  }

  /**
   * Other routes keep Drupal's own exception handling.
   */
  public function testIgnoresOtherRoutes(): void {
    $subscriber = $this->subscriber('en');
    $event = $this->event('system.admin');
    $subscriber->onException($event);
    $this->assertNull($event->getResponse());
  }

  /**
   * Renders the subscriber 403 HTML for a download deny.
   *
   * @param string $langcode
   *   Interface language id.
   * @param string|null $override
   *   Optional translateString() override (for escaping tests).
   *
   * @return string
   *   Response body.
   */
  private function renderDenied(string $langcode, ?string $override = NULL): string {
    $subscriber = $this->subscriber($langcode, $override);
    $event = $this->event('file_gate.download');
    $subscriber->onException($event);
    $response = $event->getResponse();
    $this->assertNotNull($response);
    $this->assertSame(403, $response->getStatusCode());
    return (string) $response->getContent();
  }

  /**
   * Builds a subscriber for the given interface language.
   */
  private function subscriber(string $langcode, ?string $override = NULL): DownloadDeniedSubscriber {
    $language = new Language(['id' => $langcode]);
    $manager = $this->createMock(LanguageManagerInterface::class);
    $manager->method('getCurrentLanguage')->willReturn($language);
    $subscriber = new DownloadDeniedSubscriber($manager);
    $translation = $this->createStub(TranslationInterface::class);
    $translation->method('translateString')->willReturnCallback(
      static fn(TranslatableMarkup $text): string => $override ?? 'XX:' . $text->getUntranslatedString(),
    );
    $subscriber->setStringTranslation($translation);
    return $subscriber;
  }

  /**
   * Builds an access-denied exception event for a route.
   */
  private function event(string $route): ExceptionEvent {
    $request = Request::create('/api/file-gate/download');
    $request->attributes->set('_route', $route);
    return new ExceptionEvent(
      $this->createMock(HttpKernelInterface::class),
      $request,
      HttpKernelInterface::MAIN_REQUEST,
      new AccessDeniedHttpException(),
    );
  }

}
