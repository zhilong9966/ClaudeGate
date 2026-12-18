#!/bin/sh
# certbot --deploy-hook：证书签发 / 续期后复制给 puregate-probe 用户可读的位置。
# 服务每分钟检查一次证书文件，变了自动换上，不用重启。
set -eu
dir=/etc/puregate-probe/tls
install -d -m 0750 -o root -g puregate-probe "$dir"
install -m 0640 -o root -g puregate-probe "$RENEWED_LINEAGE/privkey.pem" "$dir/privkey.pem"
install -m 0644 -o root -g puregate-probe "$RENEWED_LINEAGE/fullchain.pem" "$dir/fullchain.pem"
