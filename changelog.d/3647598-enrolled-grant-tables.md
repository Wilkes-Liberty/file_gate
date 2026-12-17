---
section: Changed
---
Enrolled grant fields now keep grant records, use counters, kill horizons and
the field protection marker in File Gate tables instead of core's shared
`key_value_expire` table, so a host can protect them at the database level.
Update `file_gate_update_10003` moves existing enrolled rows in one verified
transaction and refuses on any disagreement. Cron removes expired rows.
Ordinary fields are unchanged.
