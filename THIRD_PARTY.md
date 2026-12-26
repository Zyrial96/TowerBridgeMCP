# Third-party notices

This source package excludes compiled agents, APKs, container layers, model weights, voice service credentials and the deployment-specific backend. Go modules are listed in [go.mod](agent/go.mod). The optional Android source requires Android SDK 36 and the Android Gradle plugin 9.5.3. Service images additionally install operating-system packages, including Android platform tools, Poppler and Tesseract. Check the exact image and runtime notices before any binary redistribution.

## Dependency inventory

Package and license names below are taken from the locked packages or installed distribution metadata. They describe a source build, including test dependencies. Dependencies are obtained separately. Preserve their license texts and notices if distributing a bundled build. System tools and container base images are outside this package list.

| Component | Version | Declared license |
| --- | --- | --- |
| annotated-types | 0.8.0 | MIT |
| anyio | 4.16.0 | MIT |
| asyncssh | 2.25.0 | EPL-2.0 OR GPL-2.0-or-later |
| attrs | 26.1.0 | MIT |
| cffi | 2.1.1 | MIT-0 |
| charset-normalizer | 3.5.3 | MIT |
| click | 8.5.1 | BSD-3-Clause |
| cryptography | 51.0.1 | Apache-2.0 OR BSD-3-Clause |
| defusedxml | 0.7.1 | PSFL |
| et-xmlfile | 2.0.0 | MIT |
| github.com/UserExistsError/conpty | v0.1.4 | MIT |
| github.com/creack/pty | v1.1.24 | MIT |
| golang.org/x/sys | v0.8.0 | BSD-3-Clause |
| h11 | 0.16.0 | MIT |
| httpcore2 | 2.18.1 | BSD-3-Clause |
| httpx | 0.29.0 | BSD-3-Clause |
| httpx2 | 2.18.1 | BSD-3-Clause |
| idna | 3.22 | BSD-3-Clause |
| jsonschema | 4.26.0 | MIT |
| jsonschema-specifications | 2025.9.1 | MIT |
| lxml | 6.2.1 | BSD-3-Clause |
| mcp | 2.4.1 | MIT |
| mcp-types | 2.4.1 | MIT |
| olefile | 0.47 | BSD |
| openpyxl | 3.1.5 | MIT |
| opentelemetry-api | 1.46.2 | Apache-2.0 |
| pillow | 13.0.0 | MIT-CMU |
| pycparser | 3.12 | BSD-3-Clause |
| pydantic | 2.14.4 | MIT |
| pydantic-core | 2.50.5 | MIT |
| pyjwt | 2.15.1 | MIT |
| pypdf | 7.4.2 | BSD-3-Clause |
| pypdfium2 | 5.16.0 | BSD-3-Clause, Apache-2.0, dependency licenses |
| python-docx | 1.2.0 | MIT |
| python-multipart | 0.0.37 | Apache-2.0 |
| referencing | 0.37.0 | MIT |
| regex | 2026.12.23 | Apache-2.0 AND CNRI-Python |
| reportlab | 5.2.0 | BSD license (see license.txt for details), Copyright (c) 2000-2025, ReportLab Inc. |
| rpds-py | 2026.9.1 | MIT |
| sse-starlette | 4.0.1 | BSD-3-Clause |
| starlette | 1.11.2 | BSD-3-Clause |
| truststore | 0.10.5 | MIT |
| typing-extensions | 4.16.0 | PSF-2.0 |
| typing-inspection | 0.4.5 | MIT |
| uvicorn | 0.58.0 | BSD-3-Clause |
| xlrd | 2.0.2 | BSD |
| xlwt | 1.3.0 | BSD |
