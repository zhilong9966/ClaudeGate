#!/bin/sh
# certbot --manual-auth-hook：把 DNS-01 验证值写进 puregate-probe（只监听本机的管理接口）
set -eu
curl -fsS -X POST -G "http://127.0.0.1:8053/acme/txt" \
  --data-urlencode "name=_acme-challenge.${CERTBOT_DOMAIN}" \
  --data-urlencode "value=${CERTBOT_VALIDATION}"
