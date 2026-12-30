# Base images pinned by digest for reproducible builds (Node v22.23.5, uv 0.13.10)
FROM node:22-bookworm-slim@sha256:e9f565d32859f0cbfb52125eafe8be39390f24dac302dc3cdf566e8ba3ab21ee

ENV DEBIAN_FRONTEND=noninteractive

COPY --from=ghcr.io/astral-sh/uv:0.13.10@sha256:9a080616fc96583cc7014041433121eec66b0e00d255a25b4d9ba81397716fbb /uv /uvx /usr/local/bin/

RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    dnsutils \
    fd-find \
    ffmpeg \
    gh \
    git \
    iproute2 \
    jq \
    less \
    locales \
    nano \
    openssh-client \
    procps \
    python3 \
    python3-pip \
    python3-venv \
    ripgrep \
    tzdata \
    unzip \
    && sed -i 's/^# *\(en_US.UTF-8 UTF-8\)/\1/' /etc/locale.gen \
    && locale-gen en_US.UTF-8 \
    && ln -snf /usr/share/zoneinfo/America/New_York /etc/localtime \
    && echo "America/New_York" > /etc/timezone \
    && ln -sf /usr/bin/fdfind /usr/local/bin/fd \
    && rm -rf /var/lib/apt/lists/*

ARG CLAUDE_CODE_VERSION=2.1.352
RUN npm install -g "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" \
    && npm cache clean --force \
    && claude --version \
    && uv --version \
    && gh --version \
    && ffmpeg -version | head -n 1

RUN groupadd -g 501 dev \
    && useradd -m -u 501 -g 501 -G 20 -s /bin/bash dev \
    && mkdir -p /workspace/projects /etc/devbox /var/lib/dbus \
    && chown -R 501:501 /workspace /home/dev

COPY content-guard.py /etc/devbox/content-guard.py
COPY entrypoint.sh /usr/local/bin/workspace-entrypoint.sh
COPY open-url-hint /usr/local/bin/open-url-hint
COPY claude-cli-guard /tmp/claude-cli-guard
RUN mv /usr/local/bin/claude /usr/local/bin/claude-real \
    && mv /tmp/claude-cli-guard /usr/local/bin/claude \
    && chmod 0755 /etc/devbox/content-guard.py /usr/local/bin/workspace-entrypoint.sh /usr/local/bin/open-url-hint /usr/local/bin/claude \
    && /usr/local/bin/claude --version

ENV TZ=America/New_York \
    LANG=en_US.UTF-8 \
    LC_ALL=en_US.UTF-8 \
    HOME=/home/dev \
    USER=dev \
    SHELL=/bin/bash \
    BROWSER=/usr/local/bin/open-url-hint

USER 501:501
WORKDIR /workspace
ENTRYPOINT ["/usr/local/bin/workspace-entrypoint.sh"]
CMD ["sleep", "infinity"]
