---
section: Changed
---
Module info files now declare the PHP floors Drupal's installer actually
enforces (`8.2` on the base module, `8.3` on the 11.4-only submodules). A
tarball enable on an older runtime is refused instead of fatalling on
`readonly` classes. The Composer constraint is unchanged (`>=8.2`).
