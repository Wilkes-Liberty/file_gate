---
section: Security
---
Gate decisions now read a file's current references. Core's
`FileReferenceResolver` keeps references for the life of the process, so a
long-running process (Drush, cron, queue workers, batch) could decide access
on references read before the file was attached to a gated field.
`file_gate.file_references` is now a File Gate service that extends core's
resolver with a private memory cache it clears before each lookup.
