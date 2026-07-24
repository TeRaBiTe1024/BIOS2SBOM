"""
CoSWID / uSWID reader/writer (optional).

CoSWID (IETF RFC 9393) is the concise binary (CBOR) encoding of a SWID tag;
uSWID (fwupd) is a container that packs one or more CoSWID tags behind a magic
header, which is what cert-uefi-parser reads out of a firmware image.

To avoid shipping a hand-rolled, possibly non-conformant CBOR/CoSWID encoder,
this optional format is handled through the reference ``uswid`` library
(Richard Hughes / the fwupd project, LGPL-2.1-or-later). ``uswid`` is already a
dependency of cert-uefi-parser, so it is present whenever the firmware feature
is installed. When it is absent, the functions raise a clear, actionable error
instead of failing obscurely; the core literature formats (CycloneDX, SPDX,
SWID) remain fully dependency-free.
"""
from __future__ import annotations

from ..model import Component, Document, Hash, Tool

_HINT = ("CoSWID/uSWID support needs the 'uswid' package. Install it with "
         "'pip install uswid' (it is also pulled in by cert-uefi-parser). "
         "The CycloneDX, SPDX and SWID formats work without it.")


def available() -> bool:
    try:
        import uswid  # noqa: F401
        return True
    except Exception:
        return False


def _require():
    try:
        import uswid  # noqa: F401
        return uswid
    except Exception as exc:  # pragma: no cover - environment dependent
        raise RuntimeError(_HINT) from exc


def _alg_name(alg_id) -> str:
    name = str(getattr(alg_id, "name", alg_id)).replace("_", "-").upper()
    return {"SHA256": "SHA-256", "SHA384": "SHA-384",
            "SHA512": "SHA-512"}.get(name, name)


def read_bytes(blob: bytes, name: str = "coswid") -> Document:
    uswid = _require()
    doc = Document(name=name, source_format="coswid")
    try:
        container = uswid.uSwidContainer()
        # Newer uswid exposes load via format classes; try the common paths.
        loaded = False
        for fmt_attr in ("uSwidFormatUswid", "uSwidFormatCoswid"):
            fmt_cls = getattr(uswid, fmt_attr, None)
            if fmt_cls is None:
                continue
            try:
                container = fmt_cls().load(blob)  # type: ignore[assignment]
                loaded = True
                break
            except Exception:
                continue
        if not loaded:
            raise RuntimeError("uswid could not parse the CoSWID/uSWID blob")
    except Exception as exc:
        raise RuntimeError(f"{_HINT}\n(underlying error: {exc})") from exc

    # uswid containers are iterable over their components; older versions also
    # exposed a `.components` attribute, so fall back to it when present.
    components = list(container) or list(getattr(container, "components", []) or [container])
    root = Component(name=name, comp_type="firmware", ref=f"root:{name}")
    for c in components:
        comp = Component(
            name=getattr(c, "software_name", None) or getattr(c, "tag_id", "") or name,
            version=getattr(c, "software_version", "") or "",
            comp_type="firmware",
            ref=getattr(c, "tag_id", "") or "",
        )
        for p in getattr(c, "payloads", []) or []:
            for h in getattr(p, "hashes", []) or []:
                if getattr(h, "value", None):
                    comp.hashes.append(Hash(_alg_name(getattr(h, "alg_id", "SHA-256")),
                                            h.value))
        for e in getattr(c, "entities", []) or []:
            if getattr(e, "name", None):
                comp.supplier = comp.supplier or e.name
        root.children.append(comp)
    doc.root = root
    return doc


def write_bytes(doc: Document) -> bytes:
    uswid = _require()
    container = uswid.uSwidContainer()
    for comp in doc.flat_components():
        c = uswid.uSwidComponent()
        try:
            c.tag_id = comp.ref
            c.software_name = comp.name
            # uswid requires a software_version to serialise CoSWID; firmware
            # modules usually have none, so fall back to a neutral placeholder.
            c.software_version = comp.version or "0"
            # uswid also requires at least one entity (a tag creator) per
            # component; use the tool's identity, as in the SWID writer.
            c.add_entity(uswid.uSwidEntity(
                name="UFAM/ICOMP",
                regid="https://icomp.ufam.edu.br/ns/biosbom/1.0",
                roles=[uswid.uSwidEntityRole.TAG_CREATOR]))
        except Exception:
            pass
        ph = comp.primary_hash("SHA-256")
        if ph is not None:
            try:
                payload = uswid.uSwidPayload()
                payload.name = comp.name
                h = uswid.uSwidHash(value=ph.value)
                payload.add_hash(h)
                c.add_payload(payload)
            except Exception:
                pass
        try:
            container.append(c)
        except Exception:
            pass
    for fmt_attr in ("uSwidFormatUswid", "uSwidFormatCoswid"):
        fmt_cls = getattr(uswid, fmt_attr, None)
        if fmt_cls is None:
            continue
        try:
            return fmt_cls().save(container)  # type: ignore[return-value]
        except Exception:
            continue
    raise RuntimeError("uswid is installed but its save API could not be used; "
                       "please report the uswid version.")
