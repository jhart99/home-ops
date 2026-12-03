# hermes-agent with the matrix-e2ee extra baked into the image venv.
#
# Why: /opt/hermes/.venv lives in the container image filesystem, NOT on the
# /opt/data PVC, so anything installed at pod runtime is lost on pod
# recreation. Baking the Matrix E2EE closure here lets the Matrix gateway set
# up its Olm decryptor on every boot with no lazy install and no compile at
# connect (see jhart99/home-ops#2127).
#
# The base image already ships gcc/g++/make/cmake and libolm-dev (upstream
# installs them so runtime pm installs can compile python-olm), so no extra
# apt packages are needed. python-olm has no wheel for the image's Python and
# compiles its vendored libolm: that build needs cmake < 4 (upstream: the
# vendored libolm fails to compile on CMake >= 4; Debian trixie ships 3.31).
#
# amd64 only: the hermes workload pins kubernetes.io/arch: amd64
# (kubernetes/apps/ai/hermes/app/helmrelease.yaml defaultPodOptions).
#
# IMAGE_TAG is the pushed image tag - single source of truth, derived by the
# build workflow via sed. When bumping the base: update the FROM tag AND
# digest together (the digest is authoritative in FROM) and bump IMAGE_TAG.
ARG IMAGE_TAG=0.23.6-e2ee.1

# The exact official image currently deployed by the hermes HelmRelease.
FROM nousresearch/hermes-agent:v0.23.6@sha256:0baca7f8fc79c3cac0b06d3537e8d2e98b5ee1283f2d7d73a763d42cabfa579b

# The base image runs as root by default (upstream declares no USER);
# explicit here so the install step cannot regress if upstream adds one.
USER root

# Install the matrix-e2ee closure into the image's managed venv
# (/opt/hermes/.venv). Primary path: hermes' own package manager, which keeps
# versions consistent with the release. Fallback: pip with the exact pins
# from the v0.23.6 pyproject extras (a venv Hermes does not manage).
# The trailing import gate mirrors the adapter's own _check_e2ee_deps()
# (plugins/platforms/matrix/adapter.py): a build that would ship a broken
# closure fails here instead of at Matrix connect.
RUN set -eux; \
    if /opt/hermes/.venv/bin/python -c "from mautrix.crypto import OlmMachine" 2>/dev/null; then \
        echo "matrix-e2ee closure already present in base image"; \
    elif hermes pm install --extra matrix-e2ee; then \
        echo "matrix-e2ee closure installed via hermes pm install"; \
    else \
        /opt/hermes/.venv/bin/python -m ensurepip --upgrade; \
        /opt/hermes/.venv/bin/python -m pip install --no-cache-dir \
            "mautrix[encryption]==0.21.1" "python-olm==3.2.16" \
            "asyncpg==0.32.0" "aiosqlite==0.22.1"; \
    fi; \
    /opt/hermes/.venv/bin/python -c "from mautrix.crypto import OlmMachine; from mautrix.crypto.store.asyncpg import PgCryptoStore; import asyncpg, aiosqlite, olm; print('E2EE closure OK')"

LABEL org.opencontainers.image.title="hermes-agent-matrix-e2ee" \
      org.opencontainers.image.description="hermes-agent with the matrix-e2ee extra (mautrix[encryption] + python-olm) baked into /opt/hermes/.venv" \
      org.opencontainers.image.source="https://github.com/jhart99/home-ops" \
      org.opencontainers.image.licenses="MIT"
