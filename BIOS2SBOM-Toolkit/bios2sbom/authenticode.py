"""
Authenticode SHA-256 for PE images (optional, needs ``pefile``).

Microsoft's ``dbx`` revocations for boot components are computed over the
Authenticode hash (Microsoft Authenticode PE specification v1.1), which
excludes the PE checksum, the security directory entry and the certificate
table so that re-signing does not change the hash. When ``pefile`` is
available BIOS2SBOM Toolkit can therefore emit both the raw SHA-256 and the
Authenticode SHA-256 of each embedded PE, letting a ``dbx`` deny-list match
firmware modules correctly.

The hash routine is adapted from ``authenticode_hashes.py`` in this
repository's research bundle, which itself adapts
``compute_authenticode_hash`` from Microsoft's ``secureboot_objects``
repository (BSD-2-Clause-Patent).
"""
from __future__ import annotations

import hashlib


def available() -> bool:
    try:
        import pefile  # noqa: F401
        return True
    except Exception:
        return False


def authenticode_sha256(pe_data: bytes) -> str:
    import pefile  # type: ignore
    pe = pefile.PE(data=pe_data, fast_load=True)
    try:
        sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
        checksum_offset = pe.OPTIONAL_HEADER.dump_dict()["CheckSum"]["FileOffset"]
        cert_table_off = sec.dump_dict()["VirtualAddress"]["FileOffset"]
        cert_virt_addr = sec.VirtualAddress
        cert_size = sec.Size
        hd = pe_data[:checksum_offset]
        hd += pe_data[checksum_offset + 4: cert_table_off]
        hd += pe_data[cert_table_off + 8:
                      cert_virt_addr if cert_virt_addr else len(pe_data)]
        if cert_virt_addr and cert_size:
            hd += pe_data[cert_virt_addr + cert_size:]
        return hashlib.sha256(hd).hexdigest()
    finally:
        pe.close()
