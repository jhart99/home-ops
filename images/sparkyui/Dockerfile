# CUDA 13.0 for Blackwell GB10 (sm_121 / compute_121)
# CUDA 12.8 only supports up to sm_120, but GB10 is sm_121.
# "devel" includes nvcc so we can compile CUDA extensions like SageAttention.
FROM nvcr.io/nvidia/cuda:13.5.1-devel-ubuntu24.04 AS builder

ARG DEBIAN_FRONTEND=noninteractive
ARG COMFYUI_TAG=v0.47.5
ARG SAGEATTN_REF=main
ENV TORCH_CUDA_ARCH_LIST="12.1"
ENV CUDA_HOME=/usr/local/cuda
ENV VENV=/opt/venv

ADD https://raw.githubusercontent.com/Comfy-Org/ComfyUI/refs/tags/v0.47.5/requirements.txt /opt/ComfyUI/
RUN ls -l /opt/ComfyUI

# Base system deps
RUN apt-get update && apt-get install -y --no-install-recommends \
    git curl ca-certificates \
    python3 python3-pip python3-venv python3-dev \
    build-essential ninja-build cmake pkg-config \
    && rm -rf /var/lib/apt/lists/*

# Create venv (keeps python deps isolated inside container)
RUN python3 -m venv $VENV
ENV PATH="$VENV/bin:$PATH"

RUN pip install --no-cache-dir -U pip setuptools wheel && \
    pip install --no-cache-dir --index-url https://download.pytorch.org/whl/cu130 \
        torch torchvision torchaudio && \
    pip install --no-cache-dir -r /opt/ComfyUI/requirements.txt

# ---- SageAttention ----
# GB10 is compute capability 12.1 (sm_121).
# CUDA 13.0 NVCC supports sm_121, so we compile directly for it.

# Build/install SageAttention from repo with sm_121 support
RUN CMAKE_BUILD_PARALLEL_LEVEL=8 MAKEFLAGS="-j8" pip install --no-cache-dir --no-build-isolation \
        "git+https://github.com/thu-ml/SageAttention@${SAGEATTN_REF}" || true

# Bake the custom-node requirements into the venv at build time (Refs #2104) so
# the critical path never needs runtime pip: ComfyUI-Manager requires gitpython
# (hard requirement, import-verified below). Per-node installs are best-effort -
# upstream requirements drift at default-branch HEAD and one unsatisfiable line
# must not brick the image; the entrypoint's runtime pip loop stays as fallback.
RUN set -eux; \
    mkdir -p /tmp/custom-nodes-src; \
    git clone --depth 1 https://github.com/ltdrdata/ComfyUI-Manager.git /tmp/custom-nodes-src/ComfyUI-Manager; \
    git clone --depth 1 https://github.com/talesofai/comfyui-browser.git /tmp/custom-nodes-src/comfyui-browser; \
    git clone --depth 1 https://github.com/cubiq/ComfyUI_essentials.git /tmp/custom-nodes-src/ComfyUI_essentials; \
    for req in /tmp/custom-nodes-src/*/requirements.txt; do \
        if [ -f "$req" ]; then \
            echo "Baking custom-node requirements from $req"; \
            pip install --no-cache-dir -r "$req" \
                || echo "WARNING: partial bake from $req (entrypoint runtime pip remains the fallback)"; \
        fi; \
    done; \
    pip install --no-cache-dir gitpython; \
    python -c "import git; print('gitpython bake OK')"; \
    rm -rf /tmp/custom-nodes-src


FROM nvcr.io/nvidia/cuda:13.5.1-runtime-ubuntu24.04 AS runner
ARG COMFYUI_TAG=v0.47.5
ENV TORCH_CUDA_ARCH_LIST="12.1"
ENV CUDA_HOME=/usr/local/cuda

# Base system deps
RUN apt-get update && apt-get install -y --no-install-recommends \
    git curl ca-certificates libx11-6 \
    python3 python3-pip python3-venv  \
    && rm -rf /var/lib/apt/lists/*

# Copy the pre-built virtual environment from the builder stage
COPY --from=builder /opt/venv /opt/venv
# Expose the venv binaries to the PATH
ENV VIRTUAL_ENV=/opt/venv
ENV PATH="$VIRTUAL_ENV/bin:$PATH"

# Install ComfyUI
RUN git clone https://github.com/comfyanonymous/ComfyUI.git /opt/ComfyUI && \
    cd /opt/ComfyUI && \
    git checkout ${COMFYUI_TAG} || true

# Non-root runtime (Refs #2104): chown /opt/venv and /opt/ComfyUI (the issue's
# requirement) plus a writable HOME dir for the entrypoint's fallback pip/git.
# The Ubuntu 24.04 base already ships GID/UID 1000, so no user is created -
# USER 1000:1000 below works numerically against any base.
RUN mkdir -p /home/sparky && \
    chown -R 1000:1000 /opt/venv /opt/ComfyUI /home/sparky

# Expose ComfyUI
EXPOSE 8188

# Entry script handles runtime updates / flags
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENV HOME=/home/sparky
USER 1000:1000

ENTRYPOINT ["/entrypoint.sh"]

LABEL org.opencontainers.image.title="sparkyui" \
      org.opencontainers.image.description="ComfyUI + SageAttention for NVIDIA DGX Spark (Blackwell GB10)" \
      org.opencontainers.image.source="https://github.com/jhart99/home-ops" \
      org.opencontainers.image.licenses="MIT"
