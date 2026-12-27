FROM --platform=linux/amd64 debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive
RUN dpkg --add-architecture i386 \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        wine \
        wine32:i386 \
        wine64 \
        xvfb \
        xauth \
        python3 \
        python3-pefile \
        procps \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Pre-initialize a clean Wine prefix once during build so runtime starts in ~1s with zero network!
RUN useradd -u 65532 -m -s /usr/sbin/nologin witcher
ENV WINEPREFIX=/opt/wineprefix
ENV WINEDEBUG=-all
ENV WINEARCH=win64
RUN mkdir -p /opt/wineprefix && chown -R witcher:witcher /opt/wineprefix
USER 65532:65532
RUN xvfb-run -a wineboot --init && wineserver -w || true

USER root
# Copy clean prefix snapshot into /opt/wineprefix-tpl and let runtime copy to tmpfs
RUN cp -a /opt/wineprefix /opt/wineprefix-tpl && chmod -R a+rX /opt/wineprefix-tpl
WORKDIR /app
COPY wine_unpack.py /app/wine_unpack.py
RUN chmod 0555 /app/wine_unpack.py

USER 65532:65532
ENTRYPOINT ["python3", "/app/wine_unpack.py"]
