# syntax=docker/dockerfile:1

# Stage 1: Build static production bundle
FROM node:22-alpine AS builder
WORKDIR /app

COPY package.json package-lock.json* ./
RUN npm ci

COPY . .

ARG VITE_API_BASE_URL=""
ARG VITE_WS_BASE_URL=""
ARG VITE_DEMO_MODE="false"

ENV VITE_API_BASE_URL=$VITE_API_BASE_URL
ENV VITE_WS_BASE_URL=$VITE_WS_BASE_URL
ENV VITE_DEMO_MODE=$VITE_DEMO_MODE

RUN npm run build

# Stage 2: Lightweight non-root nginx runtime (Proxmox LXC & VPS friendly)
FROM nginxinc/nginx-unprivileged:1.27-alpine AS runtime

ENV APP_PORT=8080

USER root
COPY nginx.conf.template /etc/nginx/templates/default.conf.template
COPY --from=builder /app/dist /usr/share/nginx/html
RUN chown -R 101:101 /usr/share/nginx/html

# Drop privileges back to non-root nginx user (UID 101)
USER 101

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- "http://127.0.0.1:${APP_PORT}/health" || exit 1
