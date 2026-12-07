---
section: Tests
---
The supported-core job now qualifies against Drupal core 11.4.14, the release that fixes SA-CORE-2026-019; the 11.4.13 pin could no longer be installed because Composer blocks it for that advisory. `FileReferenceResolver::getReferencingRevision()` reads the loaded revision as the wider entity type, so PHPStan on core 11.4 no longer reports the fieldable check as always true while 10.6 and 11.3 keep the same runtime guard.
