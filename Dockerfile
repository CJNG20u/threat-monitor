# syntax=docker/dockerfile:1

# Stage 1: build the approved React PWA
FROM node:22-alpine AS frontend
WORKDIR /build
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY index.html vite.config.ts tsconfig.json ./
COPY public ./public
COPY src ./src
RUN npm run build

# Stage 2: single non-root FastAPI runtime serving PWA + API + WebSocket
FROM python:3.13-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    STATIC_DIR=/app/static

RUN groupadd --gid 10001 xlab \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin xlab

WORKDIR /app
COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/app ./app
COPY backend/migrations ./migrations
COPY --from=frontend /build/dist ./static

RUN mkdir -p /data/db /data/geoip && chown -R 10001:10001 /app /data

USER 10001:10001
EXPOSE 8000 8001

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/ready', timeout=4)" || exit 1

CMD ["python", "-m", "app"]
