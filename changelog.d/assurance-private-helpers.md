---
section: Changed
---
`Assurance::requiredAcrList()` and `WebAuthnCeremony::isAvailable()` are
private. Neither is on an interface; both are used only inside their
final defining classes.
