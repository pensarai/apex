FROM oven/bun:1.4.5@sha256:3aa040e5445efa09d75bb428a64ba50db13e2b3ac9b6b0c7f145615f62b2ee18 AS bun

FROM node:22.23.5-slim@sha256:e9f565d32859f0cbfb52125eafe8be39390f24dac302dc3cdf566e8ba3ab21ee AS node

# Kali is a rolling release with no version tags, so the digest is the pin.
FROM kalilinux/kali-rolling:latest@sha256:69a9a33d98a584a537bd0f7144d20c3b6d23f3bafa9ffcf0cadf4c5f186d02ff

ENV DEBIAN_FRONTEND=noninteractive

ARG USER=pentest
ARG UID=1000
ARG GID=1000

# Core tooling and common pentest utilities
RUN apt-get update && apt-get dist-upgrade -y && \
    apt-get install -y --no-install-recommends \
      sudo git curl wget ca-certificates tmux \
      python3 python3-pip python3-venv \
      build-essential gcc g++ make cmake perl ruby \
      netcat-openbsd socat nmap tcpdump iproute2 iputils-ping \
      gdb gdb-multiarch binutils-multiarch \
      strace ltrace hexedit upx \
      binwalk radare2 \
      unzip zip xz-utils zlib1g-dev \
      gobuster sqlmap nikto hydra john hashcat \
      foremost exiftool \
      wireshark-common \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

# Node.js (required by @pensar/apex's pensar binary), from the digest-pinned
# official image. Its Debian base is not Kali's, but node links only libc,
# libstdc++ and libgcc, which Kali ships newer.
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/include/node /usr/local/include/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
COPY --from=node /usr/local/LICENSE /usr/local/share/doc/node/LICENSE
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm && \
    ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx && \
    ln -s ../lib/node_modules/corepack/dist/corepack.js /usr/local/bin/corepack && \
    node --version && npm --version && corepack --version

# bun system-wide (required for @pensar/apex), the same release as CI's (setup-bun),
# from the digest-pinned official image. BUN_INSTALL puts global installs in
# /usr/local so the non-root user can run them.
ENV BUN_INSTALL="/usr/local"
COPY --from=bun /usr/local/bin/bun /usr/local/bin/bun
RUN ln -s bun /usr/local/bin/bunx && bun --version

# Install @pensar/apex globally. The install cache only duplicates the installed
# packages, so it goes in the same layer.
# renovate: datasource=npm depName=@pensar/apex
RUN bun install -g @pensar/apex@2.7.0 && rm -rf /usr/local/install/cache

# Create non-root user for safety
RUN groupadd -g ${GID} ${USER} || true \
    && useradd -m -u ${UID} -g ${GID} -s /bin/bash ${USER} \
    && echo "${USER} ALL=(ALL) NOPASSWD: ALL" > /etc/sudoers.d/${USER} \
    && chmod 0440 /etc/sudoers.d/${USER}

WORKDIR /home/${USER}
USER ${USER}
ENV HOME=/home/${USER}
RUN pensar --version

# Load variables from ~/.env automatically for convenience inside the shell
# Uses set -a / source instead of xargs to handle comments and empty lines
RUN echo 'if [ -f ~/.env ]; then' >> ~/.bashrc && \
    echo '    set -a' >> ~/.bashrc && \
    echo '    source ~/.env' >> ~/.bashrc && \
    echo '    set +a' >> ~/.bashrc && \
    echo 'fi' >> ~/.bashrc && \
    echo 'if [ -f ~/.env ]; then' >> ~/.zshrc && \
    echo '    set -a' >> ~/.zshrc && \
    echo '    source ~/.env' >> ~/.zshrc && \
    echo '    set +a' >> ~/.zshrc && \
    echo 'fi' >> ~/.zshrc

# Default entrypoint: interactive shell
ENTRYPOINT ["/bin/bash"]
