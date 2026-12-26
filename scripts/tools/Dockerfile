# Helper image of the scripts in scripts/. It signs the detections of this
# checkout with a development key, makes version data from public lists, and
# prints reports in plain words.
#
# It holds the pipeline (provaforge) with the pinned packages of
# pipeline/requirements.lock and the scanner binary of the scanner image, which
# lints every detection before it is signed. It holds no key and no content.
# The scripts start it without rights and never as root, and without a network
# except for the download of the public lists.
#
# Build it from the root of the project. Dockerfile.dockerignore next to this
# file decides what the build can see:
#
#   docker build -f scripts/tools/Dockerfile -t provaset-tools:dev .
#
# Behind a proxy that inspects TLS, pass the proxy and its certificates as for
# the scanner image (see the root Dockerfile).

ARG SCANNER_IMAGE=provaset:dev
ARG PYTHON_IMAGE=python:3.12-slim-bookworm

FROM ${SCANNER_IMAGE} AS scanner

FROM ${PYTHON_IMAGE}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/opt/provaset/pipeline \
    PROVAFORGE_SCHEMA_DIR=/opt/provaset/schema \
    PROVAFORGE_REGISTER=/opt/provaset/sources/register.yaml \
    PROVASET_BIN=/usr/local/bin/provaset

# Every package is pinned by version and hash.
COPY pipeline/requirements.lock /opt/provaset/requirements.lock
RUN --mount=type=secret,id=build_ca \
    if [ -s /run/secrets/build_ca ]; then export PIP_CERT=/run/secrets/build_ca; fi; \
    python3 -m pip install --no-cache-dir --no-compile --disable-pip-version-check --root-user-action=ignore \
        --require-hashes --only-binary :all: --no-deps -r /opt/provaset/requirements.lock

COPY pipeline/provaforge/ /opt/provaset/pipeline/provaforge/
COPY schema/ /opt/provaset/schema/
# The register of sources: no address that it does not name is asked.
COPY sources/register.yaml /opt/provaset/sources/register.yaml
COPY scripts/tools/show_report.py scripts/tools/show_batch.py /opt/provaset/
COPY --from=scanner /usr/local/bin/provaset /usr/local/bin/provaset

RUN python3 -m provaforge.cli --version && python3 -c 'from provaforge import register; register.load()' && provaset version

WORKDIR /tmp
USER 65532:65532
CMD ["python3", "-m", "provaforge.cli", "--help"]
