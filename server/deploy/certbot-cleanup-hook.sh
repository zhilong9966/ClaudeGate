#!/bin/sh
# certbot --manual-cleanup-hook：验证完删掉 TXT 记录
set -eu
curl -fsS -X DELETE -G "http://127.0.0.1:8053/acme/txt" \
  --data-urlencode "name=_acme-challenge.${CERTBOT_DOMAIN}" \
  --data-urlencode "value=${CERTBOT_VALIDATION}"
