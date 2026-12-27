FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    radare2 \
    upx-ucl \
    file \
    binutils \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /sandbox
RUN useradd -m -u 10001 -s /usr/sbin/nologin sandbox

COPY server.py /sandbox/server.py
RUN chown -R sandbox:sandbox /sandbox

USER sandbox
EXPOSE 9090

CMD ["python3", "/sandbox/server.py"]
