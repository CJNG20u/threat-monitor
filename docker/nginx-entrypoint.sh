#!/bin/sh
set -eu

mkdir -p /tmp/nginx/client_temp /tmp/nginx/proxy_temp \
         /tmp/nginx/fastcgi_temp /tmp/nginx/uwsgi_temp /tmp/nginx/scgi_temp

: "${APP_PORT:=8080}"
: "${BACKEND_HOST:=backend}"
: "${BACKEND_PORT:=8000}"
: "${DASHBOARD_PROXY_SECRET:=}"
export APP_PORT BACKEND_HOST BACKEND_PORT DASHBOARD_PROXY_SECRET

envsubst '${APP_PORT} ${BACKEND_HOST} ${BACKEND_PORT} ${DASHBOARD_PROXY_SECRET}' \
  < /etc/nginx/templates/default.conf.template \
  > /tmp/nginx/default.conf

exec "$@"
