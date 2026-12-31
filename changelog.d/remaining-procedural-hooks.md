---
section: Changed
---
Remaining hooks (help, mail, file_download, field-config form alter, and
cron) now live in `#[Hook]` classes. `file_gate.module` is gone. Drupal 11.4
auto-registers those classes, so YAML entries that only repeated that were
dropped.
