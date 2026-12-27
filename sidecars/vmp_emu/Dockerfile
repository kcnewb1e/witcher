FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake pkg-config \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir unicorn capstone pefile

RUN useradd -u 65532 -m -s /usr/sbin/nologin witcher
WORKDIR /app
COPY emu_worker.py /app/emu_worker.py
RUN chmod 0555 /app/emu_worker.py

USER 65532:65532
ENTRYPOINT ["python3", "/app/emu_worker.py"]
