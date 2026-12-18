# puregate-probe：自建 DNS 泄露检测服务

PureGate 默认用第三方的 ip.net.coffee 做 DNS 泄露检测，那个服务经常返回空结果。`puregate-probe` 是一个可以自己部署的替代品：一个 Go 写的单文件程序，放在你自己的海外 VPS 上，用你自己的域名。

它提供：

| 功能 | 端口 | 用途 |
|---|---|---|
| 权威 DNS，负责 `d.<你的域名>` | 53/udp + 53/tcp | 任何 `<token>-<n>.d.<域名>` 的查询都按 token 记下"是哪个递归解析器来问的"（保留 2 分钟），并回应本机 IP |
| `GET /api/dns/result/{token}` | 443 | 返回 `{"dns_servers": ["1.2.3.4", ...], "client_subnets": [...]}`，客户端 `src-tauri/src/detect/dns_leak.rs` 解析的就是这个格式 |
| `GET /pixel.gif` | 443 | 1×1 GIF，任何主机名都能访问（客户端会请求 `https://<token>-1.d.<域名>/pixel.gif`） |
| `GET /ip` | 443 | 返回调用者的公网 IP（纯文本；加 `?format=json` 返回 `{"ip": "..."}`），可作为出口 IP 的备用回显 |
| STUN Binding 回显 | 3478/udp | UDP 出口检测（等价于 WebRTC 泄露检测） |
| 管理接口（只监听 127.0.0.1:8053） | — | 给 certbot 钩子写 DNS-01 验证用的 TXT 记录 |

IP 风险评分（住宅 / VPN / 滥用）继续用 PureGate 的本地离线库或第三方服务，这个程序不做。

## 原理

1. PureGate 生成随机 token，解析 `token-1.d.example.com`。
2. 这条查询会被你电脑实际使用的那个递归解析器（运营商 DNS、Clash 的上游 DNS、代理出口的 DNS……）送到 `d.example.com` 的权威服务器，也就是这台 VPS。
3. VPS 记下"来问 token 的解析器 IP"。
4. PureGate 再请求 `https://d.example.com/api/dns/result/token`，拿到解析器 IP 列表，查归属地。解析器在国内，就说明 DNS 走了直连，也就是泄露了。

## 部署前必读

- **不要部署在代理中转 VPS 上。** 你的 Clash 规则把中转 VPS 的 IP 设成了 `DIRECT`（直连）。检测服务放在那里的话，PureGate 访问检测服务的流量就会绕过住宅出口直连过去，结果会误报泄露。请另用一台海外 VPS（最便宜的就够：64 MB 内存、单核）。
- 需要一个你能管理 DNS 的域名（下面用 `example.com` 代替）。检测子域用 `d.example.com`，NS 主机名用 `ns1.example.com`。
- VPS 需要公网 IPv4（下面用 `203.0.113.10` 代替），并且云厂商没有封入站 53 端口。

---

## 第 1 步：用 git 拉取并安装（推荐）

在 VPS 上执行。只检出 `server/` 目录，不会把客户端代码拉下来：

```sh
sudo apt-get update && sudo apt-get install -y git curl
git clone --depth 1 --branch feat/self-hosted-dns-probe --filter=blob:none --sparse \
  https://github.com/zhilong9966/ClaudeGate.git ~/puregate
cd ~/puregate && git sparse-checkout set server
sudo sh server/deploy/install.sh
```

`install.sh` 会自动安装 Go（如果没有）、编译、创建 `puregate-probe` 用户、安装 systemd 服务和 certbot 钩子。首次运行后按第 2 步编辑 `/etc/puregate-probe/env`，再 `sudo systemctl restart puregate-probe`。

**以后升级**只要：

```sh
cd ~/puregate && git pull && sudo sh server/deploy/install.sh
```

装好后直接跳到第 2 步的"编辑 env"。下面的"在本机编译再上传"是不想在 VPS 上装 git / Go 时的另一种方式。

## 第 1 步（另一种方式）：在本机编译再上传

在你的 Windows 电脑上，进入仓库的 `server` 目录交叉编译（需要 Go 1.26 以上；本机 Go 版本旧也没关系，Go 会自动下载新工具链）：

```powershell
cd server; $env:GOOS="linux"; $env:GOARCH="amd64"; $env:CGO_ENABLED="0"; go build -trimpath -ldflags="-s -w" -o puregate-probe .; Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED
```

ARM 机器（例如甲骨文 Ampere）把 `amd64` 换成 `arm64`。可以先在 VPS 上用 `uname -m` 看架构：`x86_64` 对应 amd64，`aarch64` 对应 arm64。

把程序和部署文件传到 VPS：

```powershell
scp puregate-probe root@203.0.113.10:/root/
```

```powershell
scp -r deploy root@203.0.113.10:/root/
```

## 第 2 步：在 VPS 上安装

以下命令在 VPS 上用 root 执行（Debian / Ubuntu 为例）。

```sh
# 专用的系统用户（不能登录）
useradd --system --no-create-home --shell /usr/sbin/nologin puregate-probe

# 程序
install -m 0755 /root/puregate-probe /usr/local/bin/puregate-probe

# 配置和 certbot 钩子
install -d -m 0755 /etc/puregate-probe
install -m 0644 /root/deploy/env.example /etc/puregate-probe/env
install -m 0755 /root/deploy/certbot-*.sh /etc/puregate-probe/
install -m 0644 /root/deploy/puregate-probe.service /etc/systemd/system/
```

编辑 `/etc/puregate-probe/env`，按实际情况填写：

```sh
# 检测子域
ZONE=d.example.com
# 这台 VPS 的公网 IPv4（curl -4 ifconfig.me 可查）
IP4=203.0.113.10
# 建议留空：检测流量只走 IPv4，结果更干净
IP6=
# 第 4 步在上级域名里设的 NS 主机名
NS=ns1.example.com
```

注意注释要单独一行，不能写在值的后面（systemd 会把它当成值的一部分）。

### 让出 53 端口（Ubuntu 必做）

Ubuntu 自带的 `systemd-resolved` 占着 53 端口。先看一下：

```sh
ss -lunp | grep ':53 '
```

如果输出里有 `systemd-resolve`，关掉它的本地监听（VPS 自己照样能解析域名）：

```sh
mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nDNSStubListener=no\n' > /etc/systemd/resolved.conf.d/no-stub.conf
ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
systemctl restart systemd-resolved
```

### 启动服务

```sh
systemctl daemon-reload
systemctl enable --now puregate-probe
systemctl status puregate-probe --no-pager
journalctl -u puregate-probe -n 30 --no-pager
```

日志里能看到 `DNS 监听 udp :53`、`DNS 监听 tcp :53`、`STUN 监听 udp :3478`、`HTTPS 监听 :443`。现在会有一条"证书还没有申请"的警告，这是正常的，第 5 步之后就会消失。

## 第 3 步：开防火墙端口

需要放行：**53/udp、53/tcp、443/tcp、3478/udp**。

VPS 上如果用 ufw：

```sh
ufw allow 53/udp
ufw allow 53/tcp
ufw allow 443/tcp
ufw allow 3478/udp
ufw allow 22/tcp      # 别把自己的 SSH 关在外面
ufw enable
```

**云厂商控制台里的"安全组 / 防火墙"也要放行同样的端口**（阿里云国际、腾讯云、AWS、GCP、甲骨文都有这一层，跟系统里的 ufw 是两回事）。

**Google Cloud（GCE）**：系统里默认没有 ufw，只有 VPC 防火墙。在控制台"VPC 网络 → 防火墙 → 创建防火墙规则"：方向"入站"，目标"指定的目标标记" `puregate-probe`，来源 IPv4 范围 `0.0.0.0/0`，协议和端口勾选 TCP `53,443` 和 UDP `53,3478`。然后到"Compute Engine → 虚拟机实例 → 这台机器 → 修改 → 网络标记"加上 `puregate-probe`。用 gcloud 命令行的话：

```sh
gcloud compute firewall-rules create puregate-probe --direction=INGRESS --network=default \
  --allow=tcp:53,udp:53,tcp:443,udp:3478 --source-ranges=0.0.0.0/0 --target-tags=puregate-probe
gcloud compute instances add-tags 你的实例名 --tags=puregate-probe --zone=你的可用区
```

## 第 4 步：在域名的 DNS 里设置 NS 委托

到 `example.com` 的 DNS 管理面板（域名注册商的 DNS，或者 Cloudflare 之类托管 DNS 的地方），添加两条记录：

| 类型 | 名称 | 内容 | 说明 |
|---|---|---|---|
| A | `ns1` | `203.0.113.10` | NS 主机名指向 VPS。Cloudflare 上要设成**仅 DNS（灰色云朵）**，不能开代理 |
| NS | `d` | `ns1.example.com` | 把 `d.example.com` 整个子域交给这台 VPS 负责 |

Cloudflare、阿里云解析、DNSPod、Namecheap（Advanced DNS）都支持给子域加 NS 记录。如果你的 DNS 面板没有 NS 记录类型，可以把域名的 DNS 迁到 Cloudflare 免费版。

等几分钟到半小时生效后，在任意机器上验证（Windows 用 PowerShell，Linux/macOS 用 dig）：

```powershell
Resolve-DnsName -Type NS d.example.com
Resolve-DnsName -Type A test12345678-1.d.example.com
```

```sh
dig +short NS d.example.com          # 应返回 ns1.example.com.
dig +short test12345678-1.d.example.com   # 应返回 203.0.113.10
dig +trace test12345678-1.d.example.com   # 最后一跳应来自 ns1.example.com
```

## 第 5 步：申请 HTTPS 泛域名证书（DNS-01）

客户端会访问 `https://<随机token>-1.d.example.com/pixel.gif`，主机名每次都不一样，所以需要 `*.d.example.com` 泛域名证书。泛域名证书只能用 DNS-01 方式验证。这台 VPS 本身就是 `d.example.com` 的权威 DNS，所以 certbot 通过钩子把验证记录直接写进 puregate-probe 就行了，不需要任何 DNS 服务商的 API 密钥。

```sh
apt install -y certbot curl

certbot certonly --manual --preferred-challenges dns \
  --manual-auth-hook    /etc/puregate-probe/certbot-auth-hook.sh \
  --manual-cleanup-hook /etc/puregate-probe/certbot-cleanup-hook.sh \
  --deploy-hook         /etc/puregate-probe/certbot-deploy-hook.sh \
  -d d.example.com -d '*.d.example.com' \
  -m 你的邮箱 --agree-tos --no-eff-email
```

成功后，证书会被钩子复制到 `/etc/puregate-probe/tls/`，服务在一分钟内自动换上，不用重启。

- **续期**：certbot 装好后自带 `certbot.timer`，会自动续期，并且沿用上面这几个钩子。可以用 `certbot renew --dry-run` 演练一次。
- **为什么不用 Caddy**：Caddy 申请泛域名证书需要编译对应 DNS 服务商的插件，还要给它 API 密钥。这里 VPS 自己就是权威 DNS，用 certbot 钩子更简单。

## 第 6 步：端到端验证（dig + curl 跑通一个 token）

在你自己的电脑上执行（开不开代理都可以，这一步只验证服务本身能用）：

```sh
T=$(tr -dc a-z0-9 </dev/urandom | head -c 20)
dig +short "$T-1.d.example.com"                       # 触发解析，返回 203.0.113.10
curl -s "https://d.example.com/api/dns/result/$T"     # {"dns_servers":["<你的解析器IP>", ...],"client_subnets":[...]}
curl -s https://d.example.com/ip                      # 你的出口 IP
curl -sI "https://$T-1.d.example.com/pixel.gif"       # HTTP/2 200，content-type: image/gif
```

Windows PowerShell 版：

```powershell
$T = -join ((48..57) + (97..122) | Get-Random -Count 20 | ForEach-Object { [char]$_ })
Resolve-DnsName "$T-1.d.example.com" -DnsOnly
curl.exe -s "https://d.example.com/api/dns/result/$T"
curl.exe -s https://d.example.com/ip
```

`dns_servers` 里出现 IP 就说明整条链路通了。如果是空数组 `[]`，见文末"排查"。

## 第 7 步：在 PureGate 里填写

打开 PureGate → 设置 → 网络 → **公共检测端点**，修改这几项：

| 字段 | 填写 |
|---|---|
| `dns_leak_base` | `d.example.com` |
| `dns_leak_result` | `https://d.example.com/api/dns/result/{token}`（`{token}` 原样保留） |
| `stun` | `d.example.com:3478, stun.cloudflare.com:3478`（自建的放最前面，后面保留一个公共的兜底） |

`dns_leak_base_backup` / `dns_leak_result_backup` 保持默认的 ip.net.coffee 即可：**自建服务取不到结果时（VPS 宕机、证书过期……），PureGate 会自动改用这一组再测一次**，日志里会记一条"改用备用"。STUN 本来就是列表，按顺序逐个尝试，自建的失效会自动用后面的公共服务器。

其余字段（`iprisk_*`、`geoip`、`cf_trace` 等）不用改。保存后点一次检测，在日志里能看到 DNS 泄露项列出解析器 IP。

可选：如果想用自建的 `/ip` 作为某个自定义站点的出口回显，把它的"出口检测方式"设为 `ip_echo`，地址填 `https://d.example.com/ip`。

## 第 8 步：Clash 规则（必做）

检测域名的流量必须和受保护应用一样，走住宅出口。否则检测看到的出口跟应用实际用的出口不一致，结果就没有意义。在 Clash 配置的 `rules:` **最前面**（要在所有 `DIRECT`、`GEOIP`、`MATCH` 规则之前）加上：

```yaml
rules:
  - DOMAIN-SUFFIX,d.example.com,🏡 静态住宅IP出口
  - IP-CIDR,203.0.113.10/32,🏡 静态住宅IP出口,no-resolve   # 兜底：拿不到域名的 UDP（STUN）也走住宅出口
  # ……原有规则
```

- 策略组名称要和你配置里的完全一致（包括 emoji）。
- 这也是检测服务不能放在中转 VPS 上的原因：中转 VPS 的 IP 在你的规则里是 `DIRECT`，会抢在上面这两条之前匹配。

---

## 运维

```sh
journalctl -u puregate-probe -f              # 实时日志
systemctl restart puregate-probe             # 改了 /etc/puregate-probe/env 之后
```

**升级**：重新编译，传上去后执行：

```sh
install -m 0755 /root/puregate-probe /usr/local/bin/puregate-probe && systemctl restart puregate-probe
```

**全部参数**（`puregate-probe -h`；要加参数时写到 `/etc/puregate-probe/env` 的 `EXTRA_ARGS=` 里）：

| 参数 | 默认 | 说明 |
|---|---|---|
| `-zone` | 必填 | 负责的子域 |
| `-ip4` / `-ip6` | 必填 / 空 | A / AAAA 查询回应的地址 |
| `-ns` | 必填 | NS 主机名，逗号分隔 |
| `-dns` | `:53` | DNS 监听地址 |
| `-https` | `:443` | HTTPS 监听地址，需要 `-cert` `-key` |
| `-http` | 空 | 明文 HTTP（本地测试用） |
| `-stun` | `:3478` | STUN 监听地址 |
| `-admin` | `127.0.0.1:8053` | certbot 钩子用的管理接口，只允许本机地址 |
| `-ttl` | `2m` | 每个 token 的记录保留多久 |
| `-max-tokens` | `100000` | 同时保留的 token 上限（防止被刷爆内存） |

**安全**：服务以无权限用户运行，只拿到绑定低端口的能力；管理接口拒绝监听非本机地址；只回应本子域的查询（其他域名一律 REFUSED），不是开放解析器；STUN 只回应合法的 Binding Request，响应只比请求大几十字节，不能被用来放大攻击。

## 排查

| 现象 | 原因 / 办法 |
|---|---|
| 启动失败 `bind: address already in use`（53） | systemd-resolved 占着 53 端口，见第 2 步"让出 53 端口" |
| `dig +trace` 停在上级域名，没到 ns1 | NS 委托没生效：检查第 4 步的两条记录；Cloudflare 上 `ns1` 必须是灰色云朵 |
| `dig @203.0.113.10 test12345678-1.d.example.com` 超时 | 云厂商安全组没放行 53/udp |
| 结果一直是 `{"dns_servers":[]}` | 查询的 token 和取结果的 token 不一致，或者隔了超过 2 分钟；用 `journalctl` 看服务是否在运行 |
| HTTPS 报证书错误 | `ls -l /etc/puregate-probe/tls/` 看证书是否存在；`certbot certificates` 看是否覆盖 `*.d.example.com` |
| PureGate 报 DNS 泄露，但解析器是你自己 Clash 配置里的国内 DNS | 这是真泄露：Clash 在本地解析了检测域名。确认第 8 步的规则在最前面，并开启 fake-ip |

## 开发

```sh
cd server
go test ./...      # 单元测试：token 识别、过期、ECS、ACME TXT、结果接口、STUN 编码
go vet ./...
```

本地试跑（不需要 root 和证书）：

```sh
go run . -zone d.example.com -ip4 127.0.0.1 -ns ns1.example.com -dns 127.0.0.1:15353 -http 127.0.0.1:18080 -https "" -stun 127.0.0.1:13478
dig @127.0.0.1 -p 15353 abcdefgh12-1.d.example.com
curl http://127.0.0.1:18080/api/dns/result/abcdefgh12
```
