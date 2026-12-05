---
bundle:
  name: security-remediation
  version: 0.3.0
  description: >-
    Evidence-based security diagnosis, safe remediation, prioritization, and
    plain-language reporting, loaded on demand from this checkout or cache.

includes:
  - bundle: git+https://github.com/microsoft/amplifier-foundation@f67e7093b240b3fb715b9602664ad604177ab80d#subdirectory=bundles/anchors/bundle.md
  - bundle: security-remediation:behaviors/security
---

@anchors:context/system.md
