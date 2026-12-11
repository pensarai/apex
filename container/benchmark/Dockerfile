# Docker-in-Docker image for Daytona benchmark sandboxes
# Based on official Docker DinD image for reliable nested container support

# The base links /usr/local/bin/docker-compose to its compose plugin.
FROM docker:29.10.0-dind@sha256:4bbc7223f81db790097c6dea42fb93e05b8fead4f0431fbe6ccaba6e8473201c

# Install additional tools needed for benchmarks. apk upgrade installs Alpine
# security fixes published after the base image was built.
RUN apk upgrade --no-cache && apk add --no-cache \
    bash \
    curl \
    git \
    make \
    openssl \
    jq \
    python3 \
    py3-pip \
    nodejs \
    npm

# Create working directory
WORKDIR /home/daytona

# The DinD image already has proper entrypoint for Docker daemon
# We just need to ensure it stays running