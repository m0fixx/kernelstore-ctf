# Stage 1: DB mit Flags bauen – flags.json landet NICHT im finalen Image
FROM python:3.12-slim AS builder
WORKDIR /build
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY schema.sql seed.py build_git.py flags.json ./
RUN python seed.py && python build_git.py

# Stage 2: Laufzeit-Image
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd -r shop
COPY app.py ./
COPY templates ./templates
COPY --from=builder /build/shop.db ./shop.db
COPY --from=builder /build/legacy/.git ./legacy_git
RUN chown -R shop:shop /app   # SQLite braucht Schreibrechte im Verzeichnis (Journal)
USER shop
EXPOSE 8080
# 1 Worker + Threads: Session-Secret wird pro Prozess erzeugt
CMD ["gunicorn", "-b", "0.0.0.0:8080", "-w", "1", "--threads", "8", "app:app"]
