# Helper image. It signs the detections of this checkout with a development key,
# makes version data from public lists, and prints reports in plain words.
#
# Two ways use it. The scripts in scripts/ start it for one tool at a time.
# compose.yaml runs three containers of it beside the console, and
# scripts/tools/helper.sh is what they do.
#
# It holds the pipeline (provaforge) with the pinned packages of
# pipeline/requirements.lock and the scanner binary of the scanner image, which
# lints every detection before it is signed. For compose.yaml it holds the scripts
# and the detections of this version, not signed. It holds no key. It is started
# without rights and never as root, and without a network except for the download
# of the public lists.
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
    PROVASET_BIN=/usr/local/bin/provaset \
    GOMEMLIMIT=1GiB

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
# For compose.yaml: the scripts for content, and what they sign.
COPY scripts/get-version-data.sh scripts/update-content.sh /opt/provaset/scripts/
COPY scripts/lib/common.sh scripts/lib/inside.sh scripts/lib/backup.sh /opt/provaset/scripts/lib/
COPY scripts/tools/helper.sh scripts/tools/helper_status.py /opt/provaset/scripts/tools/
COPY content/platforms.json content/retired.json content/taxonomy.yaml content/withdrawn.yaml /opt/provaset/content/
COPY content/detections/ /opt/provaset/content/detections/
COPY content/claims/ /opt/provaset/content/claims/
COPY content/fingerprints/ /opt/provaset/content/fingerprints/
COPY content/intel/ /opt/provaset/content/intel/
COPY --from=scanner /usr/local/bin/provaset /usr/local/bin/provaset

RUN python3 -m provaforge.cli --version && python3 -c 'from provaforge import register; register.load()' && provaset version

# The commands of helper.sh, and the places for the volumes of compose.yaml. A new
# volume takes owner and mode from the image that mounts it first, so /console and
# /published are the same here and in the root Dockerfile.
RUN for name in helper fetch-now accept backup restore reset-password new-master-key; do ln -s /opt/provaset/scripts/tools/helper.sh "/usr/local/bin/$name"; done \
    && mkdir -p /console/data /console/state /published/content /published/trust /published/status /sign /fetch /backups \
    && chown -R 65532:65532 /console /published /sign /fetch /backups \
    && chmod 0700 /console /console/data /console/state /sign \
    && chmod 0755 /backups /fetch /published /published/content /published/trust /published/status

WORKDIR /tmp
USER 65532:65532
CMD ["python3", "-m", "provaforge.cli", "--help"]
