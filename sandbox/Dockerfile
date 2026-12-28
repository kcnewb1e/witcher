FROM python:3.11-slim-bookworm

ARG RADARE2_VERSION=6.2.6
ARG UPX_VERSION=5.3.1
ARG JADX_VERSION=1.5.1

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    XDG_CACHE_HOME=/tmp/.cache \
    XDG_CONFIG_HOME=/tmp/.config

RUN apt-get update && apt-get install -y --no-install-recommends \
    file \
    binutils \
    dexdump \
    default-jre-headless \
    xz-utils \
    curl \
    ca-certificates \
    && ARCH="$(dpkg --print-architecture)" \
    && curl -fsSL "https://github.com/radareorg/radare2/releases/download/${RADARE2_VERSION}/radare2_${RADARE2_VERSION}_${ARCH}.deb" -o /tmp/radare2.deb \
    && (dpkg -i /tmp/radare2.deb || apt-get install -f -y --no-install-recommends) \
    && rm -f /tmp/radare2.deb \
    && curl -fsSL "https://github.com/upx/upx/releases/download/v${UPX_VERSION}/upx-${UPX_VERSION}-${ARCH}_linux.tar.xz" -o /tmp/upx.tar.xz \
    && tar -xJf /tmp/upx.tar.xz -C /tmp \
    && install -m 0755 "/tmp/upx-${UPX_VERSION}-${ARCH}_linux/upx" /usr/local/bin/upx \
    && rm -rf /tmp/upx.tar.xz "/tmp/upx-${UPX_VERSION}-${ARCH}_linux" \
    && curl -fsSL "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip" -o /tmp/jadx.zip \
    && python3 -c "import zipfile; zipfile.ZipFile('/tmp/jadx.zip').extractall('/opt/jadx')" \
    && rm -f /tmp/jadx.zip \
    && chmod +x /opt/jadx/bin/jadx \
    && ln -sf /opt/jadx/bin/jadx /usr/local/bin/jadx \
    && apt-get purge -y curl xz-utils \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/* \
    && command -v r2 rabin2 upx file dexdump jadx >/dev/null

WORKDIR /sandbox
RUN useradd -m -u 10001 -s /usr/sbin/nologin sandbox

COPY server.py /sandbox/server.py
RUN chown -R sandbox:sandbox /sandbox

USER sandbox
EXPOSE 9090

CMD ["python3", "/sandbox/server.py"]
