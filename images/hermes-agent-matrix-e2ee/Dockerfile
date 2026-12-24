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
# IMAGE_TAG is both the upstream nousresearch/hermes-agent version tag and the
# pushed GHCR image tag - single source of truth, derived by the build workflow
# via sed (e.g. v1.0.0 -> ghcr.io/jhart99/hermes-agent-matrix-e2ee:v1.0.0).
ARG IMAGE_TAG=v1.1.0

# Official Docker CLI + Buildx plugin matching dind/hermes-dind server version.
FROM docker:29.10.2-cli@sha256:cc8dfc3346c62e18fef4a763004e6a4a09edbe23c2796b5a531bc416fea27439 AS docker-cli

# The exact official image currently deployed by the hermes HelmRelease.
FROM nousresearch/hermes-agent:${IMAGE_TAG}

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

# Bake Docker CLI and Buildx plugin so `docker build` uses BuildKit against
# dind/hermes-dind rather than falling back to the deprecated legacy builder.
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker-cli /usr/local/libexec/docker/cli-plugins/docker-buildx /usr/local/lib/docker/cli-plugins/docker-buildx
RUN /usr/local/bin/docker --version && /usr/local/bin/docker buildx version

# Install mise and use it to install atuin and agy into a shared read-only store
# (/opt/mise), then symlink their binaries into /usr/local/bin so they are on
# PATH for HERMES_UID (10000) without overriding MISE_DATA_DIR at runtime (so
# runtime `mise` installs still write to /opt/data/.local/share/mise).
RUN --mount=type=secret,id=github_token \
    set -eux; \
    if [ -s /run/secrets/github_token ]; then \
        export GITHUB_TOKEN="$(cat /run/secrets/github_token)"; \
    fi; \
    curl -fsSL https://mise.run | MISE_INSTALL_PATH=/usr/local/bin/mise sh; \
    chmod 0755 /usr/local/bin/mise; \
    export MISE_DATA_DIR=/opt/mise \
           MISE_CONFIG_DIR=/opt/mise/config \
           MISE_CACHE_DIR=/tmp/mise-cache \
           MISE_STATE_DIR=/tmp/mise-state \
           MISE_YES=1; \
    /usr/local/bin/mise use -g atuin@latest agy@latest; \
    for tool in atuin agy; do \
        tool_bin="$(/usr/local/bin/mise which "$tool")"; \
        case "$tool_bin" in /opt/mise/*) ;; *) echo "unexpected $tool path: $tool_bin" >&2; exit 1 ;; esac; \
        ln -sf "$tool_bin" "/usr/local/bin/$tool"; \
    done; \
    chmod -R a+rX /opt/mise; \
    rm -rf /tmp/mise-cache /tmp/mise-state; \
    /usr/local/bin/mise --version; \
    /usr/local/bin/atuin --version; \
    /usr/local/bin/agy --version

# Install the locked pnpm tool into Hermes's managed tool store (/opt/hermes/tools)
# so `hermes_cli.venv_sync.check_runtime` reports clean runtime sync, and expose
# pnpm on PATH.
#
# pm writes /opt/hermes/tools/facts.json atomically via NamedTemporaryFile (mode
# 0600, owned by root during build). At runtime s6-overlay drops privileges to
# HERMES_UID (10000), so an unreadable facts.json causes pm.drift() to report
# ffmpeg/ripgrep out of sync and breaks default-plugin workspace setup. Fix
# permissions to world-readable, clean up build-time cache files, and verify
# check_runtime as an unprivileged UID (65534).
RUN set -eux; \
    HERMES_HOME=/opt/hermes /opt/hermes/.venv/bin/python -c 'from pm import ensure; ensure("pnpm", explicit=True)'; \
    pnpm_bin="$(/opt/hermes/.venv/bin/python -c 'from pm.install import installed_package; p = installed_package("pnpm"); assert p and p.binary; print(p.binary)')"; \
    case "$pnpm_bin" in /opt/hermes/tools/*) ;; *) echo "unexpected pnpm path: $pnpm_bin" >&2; exit 1 ;; esac; \
    chmod 0644 /opt/hermes/tools/facts.json; \
    chmod -R a+rX "$(dirname "$pnpm_bin")"; \
    rm -rf /opt/hermes/cache; \
    ln -sf "$pnpm_bin" /usr/local/bin/pnpm; \
    /usr/local/bin/pnpm --version; \
    HERMES_HOME=/tmp /opt/hermes/.venv/bin/python -c "import os; os.setgid(65534); os.setuid(65534); from pathlib import Path; from hermes_cli.venv_sync import check_runtime; err = check_runtime(Path('/opt/hermes')); assert err is None, err; print('runtime sync OK (unprivileged)')"

LABEL org.opencontainers.image.title="hermes-agent-matrix-e2ee" \
      org.opencontainers.image.description="hermes-agent with the matrix-e2ee extra (mautrix[encryption] + python-olm) baked into /opt/hermes/.venv" \
      org.opencontainers.image.source="https://github.com/jhart99/home-ops" \
      org.opencontainers.image.licenses="MIT"
