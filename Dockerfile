# syntax=docker/dockerfile:1

# Stage 1: build the static PWA shell
FROM node:22-alpine AS builder
WORKDIR /app

# Frozen lockfile only. bun.lock is not used by this project.
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY . .

ARG VITE_API_BASE_URL=""
ARG VITE_WS_BASE_URL=""
ARG VITE_DEMO_MODE="false"

ENV VITE_API_BASE_URL=$VITE_API_BASE_URL
ENV VITE_WS_BASE_URL=$VITE_WS_BASE_URL
ENV VITE_DEMO_MODE=$VITE_DEMO_MODE

RUN npm run build

# Stage 2: unprivileged nginx runtime with a read-only root filesystem
FROM nginxinc/nginx-unprivileged:1.27-alpine AS runtime

ENV APP_PORT=8080 \
    BACKEND_HOST=backend \
    BACKEND_PORT=8000 \
    DASHBOARD_PROXY_SECRET=""

USER root
COPY docker/nginx.conf /etc/nginx/nginx.conf
COPY nginx.conf.template /etc/nginx/templates/default.conf.template
COPY docker/nginx-entrypoint.sh /usr/local/bin/xlab-entrypoint.sh
COPY --from=builder --chown=101:101 /app/dist /usr/share/nginx/html
RUN chmod 0755 /usr/local/bin/xlab-entrypoint.sh

USER 101:101
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- "http://127.0.0.1:${APP_PORT}/health" || exit 1

ENTRYPOINT ["/usr/local/bin/xlab-entrypoint.sh"]
CMD ["nginx", "-g", "daemon off;"]
