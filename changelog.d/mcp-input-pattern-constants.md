---
section: Changed
---
File Gate MCP list and revoke tools now share the field-key and grant-id
input patterns as named constants instead of pasting the same regex in each
attribute and in `run()`. Accepted inputs are unchanged.
