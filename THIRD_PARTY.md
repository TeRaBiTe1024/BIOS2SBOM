# Third-party components and specifications

BIOS2SBOM Toolkit is self-contained for its core operations (SBOM format
conversion, multi-scale visualization and revocation matching all use only the
Python standard library). It nevertheless builds on external specifications and
reuses or adapts external code, all credited below. Optional features are only
active when the corresponding third-party package is installed.

## Reused / adapted source code

| Component | Origin | License | Use in this tool |
| --------- | ------ | ------- | ---------------- |
| cert-uefi-parser | CERT/SEI, Carnegie Mellon University: <https://github.com/cmu-sei/cert-uefi-parser> | BSD (SEI)-style, DM25-1401 | Full-fidelity BIOS/UEFI parsing (`--sbom`). Invoked as a separate program by `bios2sbom/firmware.py`; not modified. |
| `uswid` | Richard Hughes / the fwupd project: <https://github.com/hughsie/python-uswid> | LGPL-2.1-or-later | Optional binary CoSWID/uSWID read/write in `bios2sbom/formats/coswid.py`. Imported at runtime; not vendored. |
| `pefile` | Ero Carrera: <https://github.com/erocarrera/pefile> | MIT | Optional Authenticode SHA-256 in `bios2sbom/authenticode.py`. |
| Authenticode hash routine | Adapted from `authenticode_hashes.py` in this repository's research bundle, which adapts `compute_authenticode_hash` from Microsoft `secureboot_objects` (`scripts/authenticode_transplant.py`): <https://github.com/microsoft/secureboot_objects> | BSD-2-Clause-Patent | PE Authenticode SHA-256 computation. |
| Revocation list parsers (TXT/JSON/ESL/`EFI_VARIABLE_AUTHENTICATION_2`) | Adapted from `revocation_scan.py` in this repository's research bundle (`test-container/scan-stack/adapter`) | Same repository license | `bios2sbom/revocation.py`. |
| PE-image scanning fallback | Adapted from `authenticode_hashes.py` (research bundle) | Same repository license | Dependency-free BIOS scan in `bios2sbom/firmware.py`. |

## Data / sample artifacts

| Artifact | Origin | License | Note |
| -------- | ------ | ------- | ---- |
| `DBXUpdate-amd64.bin` (not shipped here; referenced) | UEFI Forum / Microsoft `secureboot_objects`, `PostSignedObjects/DBX/amd64/DBXUpdate.bin` | BSD-2-Clause-Patent | The production UEFI `dbx` used for revocation demonstrations. `samples/demo-revocation.esl` is a small synthetic list built for self-testing, not the production payload. |
| `lnvgy_fw_uefi_pse144o-2.52_anyos_32-64.bin` (not shipped here; referenced) | Lenovo BIOS/UEFI update (public vendor download) | Vendor terms | Real firmware used only as an optional, large-scale reference in the paper. The mandatory experiments use the synthetic `samples/demo-firmware.bin`. |
| `samples/demo-firmware.bin`, `samples/demo-bootkits.txt/.json` | Original to this tool, generated deterministically by `samples/make_demo_firmware.py` | MIT (this project) | Synthetic BIOS image and known-bad lists. Module bytes and hashes are synthetic and harmless; only the CVE ids and threat descriptions refer to real, publicly documented UEFI vulnerabilities. |

## Specifications implemented

| Format | Reference |
| ------ | --------- |
| CycloneDX 1.5 | OWASP Foundation: <https://cyclonedx.org/specification/overview/> |
| SPDX 2.3 | Linux Foundation / ISO-IEC 5962: <https://spdx.github.io/spdx-spec/v2.3/> |
| SWID | ISO/IEC 19770-2:2015; NIST IR 8060 |
| CoSWID | IETF RFC 9393 |
| UEFI `dbx` / EFI_SIGNATURE_LIST / EFI_VARIABLE_AUTHENTICATION_2 | UEFI Specification; <https://uefi.org/revocationlistfile> |
| Authenticode | Microsoft Authenticode PE specification v1.1 |
