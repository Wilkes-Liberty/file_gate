---
section: Fixed
---
Uninstall now deletes the durable primary-fields marker collection
(`file_gate_grant_primary_fields`). Drupal core never drops expirable
key-value stores, so leftover markers survived uninstall and, after a
reinstall, `GrantParticipation::protectsField()` treated those fields as
protected with no enrollment.
