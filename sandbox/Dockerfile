FROM python:3.11-slim-bookworm

ARG RADARE2_VERSION=6.2.6
ARG RADARE2_SHA256_AMD64=0dddf90e217e38a6a658881b9ec7e217198487c75b7f82a332b3cbd30834636f
ARG RADARE2_SHA256_ARM64=527a8c8a970d5d5013d46ba20d50ef884e33650285c9b3ced64f225b87b7573d

ARG UPX_VERSION=5.3.1
ARG UPX_SHA256_AMD64=a559745c9de96101f77cab4a71c396556181b748fcade73e51cc5a6268dcecad
ARG UPX_SHA256_ARM64=e227cff8f0458b9754c9fa8747d094237b34be0ad5466d6fc89d7cee542963a8

ARG JADX_VERSION=1.5.1
ARG JADX_SHA256=12fd966431903b8e15c36e5007f19343475be7d8f2a55f082e7a929eeabc937e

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
    && case "${ARCH}" in \
         amd64) R2_SHA="${RADARE2_SHA256_AMD64}"; UPX_SHA="${UPX_SHA256_AMD64}" ;; \
         arm64) R2_SHA="${RADARE2_SHA256_ARM64}"; UPX_SHA="${UPX_SHA256_ARM64}" ;; \
         *) echo "Unsupported arch: ${ARCH}" >&2; exit 1 ;; \
       esac \
    && curl -fsSL "https://github.com/radareorg/radare2/releases/download/${RADARE2_VERSION}/radare2_${RADARE2_VERSION}_${ARCH}.deb" -o /tmp/radare2.deb \
    && echo "${R2_SHA}  /tmp/radare2.deb" | sha256sum -c - \
    && (dpkg -i /tmp/radare2.deb || apt-get install -f -y --no-install-recommends) \
    && rm -f /tmp/radare2.deb \
    && curl -fsSL "https://github.com/upx/upx/releases/download/v${UPX_VERSION}/upx-${UPX_VERSION}-${ARCH}_linux.tar.xz" -o /tmp/upx.tar.xz \
    && echo "${UPX_SHA}  /tmp/upx.tar.xz" | sha256sum -c - \
    && tar -xJf /tmp/upx.tar.xz -C /tmp \
    && install -m 0755 "/tmp/upx-${UPX_VERSION}-${ARCH}_linux/upx" /usr/local/bin/upx \
    && rm -rf /tmp/upx.tar.xz "/tmp/upx-${UPX_VERSION}-${ARCH}_linux" \
    && curl -fsSL "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip" -o /tmp/jadx.zip \
    && echo "${JADX_SHA256}  /tmp/jadx.zip" | sha256sum -c - \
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
