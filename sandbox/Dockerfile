FROM python:3.11-slim

ARG JADX_VERSION=1.5.1

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    XDG_CACHE_HOME=/tmp/.cache \
    XDG_CONFIG_HOME=/tmp/.config

RUN apt-get update && apt-get install -y --no-install-recommends \
    radare2 \
    upx-ucl \
    file \
    binutils \
    dexdump \
    default-jre-headless \
    curl \
    ca-certificates \
    && curl -fsSL "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip" -o /tmp/jadx.zip \
    && python3 -c "import zipfile; zipfile.ZipFile('/tmp/jadx.zip').extractall('/opt/jadx')" \
    && rm -f /tmp/jadx.zip \
    && chmod +x /opt/jadx/bin/jadx \
    && ln -sf /opt/jadx/bin/jadx /usr/local/bin/jadx \
    && apt-get purge -y curl \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /sandbox
RUN useradd -m -u 10001 -s /usr/sbin/nologin sandbox

COPY server.py /sandbox/server.py
RUN chown -R sandbox:sandbox /sandbox

USER sandbox
EXPOSE 9090

CMD ["python3", "/sandbox/server.py"]
