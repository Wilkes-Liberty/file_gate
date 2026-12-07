---
section: Changed
---
API and audit docs now match shipped 1.12+ HTTP/audit behaviour. Mint
`503` covers a missing signing secret or a failed `audit_require_keyed`
append. Download documents that same keyed `503` (generic body, no
bytes). The audit operations table and `FileGateAudit::log()` list
`otp_session` and `grants_revoke_bulk` instead of unused `bridge` /
`webauthn_register` verbs.
