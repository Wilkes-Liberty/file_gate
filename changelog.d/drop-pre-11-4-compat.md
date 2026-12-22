---
section: Removed
---
The bundled copy of core's `FileReferenceResolver` for cores without it.
`file_gate.file_references` is now an alias of core's
`Drupal\file\FileReferenceResolver` service, which every supported core
provides and which File Gate already used on Drupal 11.4 and later.
- The procedural `hook_requirements()` and
  `hook_field_storage_config_presave()` bridges for Drupal 10. Drupal 11.4
  runs only the `#[Hook]` implementations.
- Checks for `RequirementSeverity`, `getOriginal()` and
  `Transaction::commitOrRelease()`, which every supported core has.
- Tests, CI configuration, and coding-standards and static-analysis
  configuration from release packages (`.gitattributes` `export-ignore`).
