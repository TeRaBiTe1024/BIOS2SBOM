# Self-contained image for the high-fidelity engine (CERT/SEI cert-uefi-parser).
#
# Why this exists: the high-fidelity parser has a C extension. On Linux it
# installs from a prebuilt wheel (no compiler needed), so this image builds on
# python:*-slim without Build Tools. It is meant for hosts where the parser
# cannot be pip-installed locally (e.g. Windows without the MSVC C++ Build
# Tools, or a Python version that has no wheel yet).
#
# It also applies the one-line parser fix in patches/ so that images whose
# sections use a vendor-specific compression (e.g. Intel .BIO) are parsed
# instead of aborting the whole SBOM.
#
# Build (from this directory):   docker build -t bios2sbom-hifi .
# Use (mount the folder with the BIOS as /work):
#   docker run --rm -v "$PWD:/work" bios2sbom-hifi \
#       generate -i /work/firmware.bin --engine cert -t cyclonedx-json -o /work/hifi.cdx.json
FROM python:3.12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends git patch \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY . /app

# The high-fidelity parser is the full CERT/SEI source on GitHub, NOT the old
# `cert-uefi-parser` package on PyPI (which is a much smaller, broken build).
# Install: the C-extension support (PyPI wheel), pefile, the parser from the
# CERT/SEI GitHub source, the toolkit itself, then the parser fix in-place.
ENV SETUPTOOLS_SCM_PRETEND_VERSION_FOR_CERT_UEFI_PARSER=1.0.7
RUN pip install --no-cache-dir cert-uefi-support pefile \
 && pip install --no-cache-dir "git+https://github.com/cmu-sei/cert-uefi-parser" \
 && pip install --no-cache-dir . \
 && SITE="$(python -c 'import uefi_parser, os; print(os.path.dirname(os.path.dirname(uefi_parser.__file__)))')" \
 && patch -p1 -d "$SITE" < patches/cert-uefi-parser-fixes.patch

WORKDIR /work
ENTRYPOINT ["python", "-m", "bios2sbom"]
