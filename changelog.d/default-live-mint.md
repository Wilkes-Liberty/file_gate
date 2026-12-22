---
section: Added
---
`GateMethodBase` now implements `mint()` and returns NULL, the live-decision
default. A gate method that decides access in `grants()` no longer needs its
own `mint()`. The bundled authenticated, OTP, form and commerce methods
inherit it; their behavior is unchanged.
