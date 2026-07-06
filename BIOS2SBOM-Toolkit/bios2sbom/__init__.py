"""
BIOS2SBOM Toolkit: a self-contained toolkit to generate, convert, scan and
visualize Software Bills of Materials (SBOM), including SBOMs extracted from a
BIOS / UEFI firmware image.

Public API:
    from bios2sbom import convert, firmware, revocation, visualize
    doc = convert.load(data)              # any format -> canonical Document
    text = convert.dump(doc, "spdx-json") # canonical -> any format
    doc = firmware.generate("bios.bin")   # BIOS -> canonical Document
"""
from .model import TOOL_NAME, TOOL_VERSION, Document  # noqa: F401

__all__ = ["TOOL_NAME", "TOOL_VERSION", "Document"]
__version__ = TOOL_VERSION
