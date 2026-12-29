# Capture Manager OpenWrt 插件

[English](README.md) · [更新日志](CHANGELOG.md) · [验收报告](REPORT.md)

Capture Manager 是一个 OpenWrt 局域网选择性抓包插件：只对管理员明确配置的
设备 MAC 和域名进行 HTTP/HTTPS 抓包与解密。项目包含后端包
（`capture-manager`）、LuCI 应用（`luci-app-capture-manager`）、按 MAC 的
nftables DNAT、纯 Go 透明代理/MITM、SQLite/PostgreSQL 双存储、小火箭式
JavaScript flow 脚本引擎、LuCI 原生管理界面与 14 个 MCP 工具。

服务默认关闭、默认没有任何设备；未列入域名的 TLS 连接按原始字节直通，
不会重新签发证书，因此不会打断证书锁定 App。**本插件不会自动修改 r4s
生产环境，部署和迁移需由管理员按报告中的步骤执行。**

## 功能

- 按设备 MAC + 按域名选择性抓包，支持精确域名和 `*.example.com`。
- IPv4 TCP 80/443 的 nftables DNAT，规则增量原子更新，不清 conntrack。
- 纯 Go 透明代理与选择性 TLS MITM，路由器上不需要 Python/mitmproxy 运行时。
- 本地 CA 自动生成、公开证书下载，私钥权限 `0600`。
- 默认内嵌 SQLite（`modernc.org/sqlite`，零外部服务）；可切换外部
  PostgreSQL（`lib/pq`），同一数据访问层和全部表双后端可用。
- 小火箭式 JS flow 引擎：`$httpClient`、`$persistentStore`、
  `$notification`、`log`、`$done`、`flow`；没有 `report()` 宿主分发。
- LuCI 登录与 ACL 保护的 LuCI 原生界面；MCP 仅监听回环并默认要求 Bearer
  Token（仅隔离测试可显式关闭）；包含完整简体中文翻译。
- LuCI 设备与域名选择器：添加设备时合并 DHCP 租约与邻居表列出局域网设备
  （可点选自动填入名称/MAC，也可手动输入）；添加域名时可从已有策略、可编辑
  公共预设或最近 flow 主机中选取，也支持自由输入。页面使用 LuCI 原生表单
  class 与主题变量，自动适配明暗主题和移动端。
- 保留期默认 100 天（flows/script_runs），查询最多返回最新 500 条。
- 抓包管理进程异常退出或心跳超时时，watchdog 清理插件自有 nft 表，fail-open。
- 设备/域名/脚本热更新，不重启 Go 服务或代理进程。

## 架构与数据流

```text
  局域网客户端（已配置的 MAC）
        │  TCP 80/443
        ▼
  nft 表 inet capture_manager（prerouting，按 MAC DNAT）
        │  DNAT 到每个设备独立的 127.0.0.1:<proxy_port+slot>
        ▼
  Go 透明代理（capture-manager serve）
        ├─ 读取 TLS ClientHello SNI / HTTP Host
        ├─ 名单内域名 → 用本地 CA 签发临时叶证书 → TLS 终结
        │                 → flow 入库 → 执行 JS 脚本
        └─ 其他 SNI   → 原始字节直通到 SO_ORIGINAL_DST
        ▼
  原始上游
```

管理平面由 LuCI JS 视图经 LuCI 会话与 ACL 调用 rpcd，rpcd 再通过回环控制
socket 调用 `capture-manager`；MCP 客户端则直接访问 `127.0.0.1:18090/mcp`
并通过 UCI Bearer Token 鉴权。`capture-manager serve` 只监听回环地址。
插件只拥有 `inet capture_manager`，不会 flush 其他防火墙表。

### 选择性解密与证书锁定

1. DNAT 按源 MAC 选中设备，将该设备的 TCP 80/443 送入独立代理监听端口。
2. TLS 连接先读取 ClientHello（不终结 TLS）提取 SNI。
3. SNI 命中设备域名列表时，代理用本地 CA 生成短有效期叶证书，终结 TLS，
   记录 flow 并运行匹配脚本。
4. SNI 不在列表时，原始 ClientHello 及其后所有字节原样转发到原始目的地，
   不改写证书；证书锁定 App 因此不会被非名单域名抓包打断。

明文 HTTP 使用 Host 头做同样的选择。

## 目录结构

```text
capture-manager/               # OpenWrt 后端包（Makefile、files/、Go src/）
luci-app-capture-manager/      # LuCI JS 视图、菜单、ACL、中文 PO、Makefile
tools/                         # 构建、测试、迁移、po2lmo（Apache-2.0）等
dist/current/                  # 0.2.21-r1 构建包与 SHA256SUMS
evidence/                      # 验收日志与截图（不属于安装包）
```

两个包目录可直接复制到 OpenWrt buildroot 的 `package/` 下。根项目使用 MIT
许可证；`tools/po2lmo/` 是 Apache-2.0 的构建期工具。

## 安装

### 预构建 APK

先校验摘要，再安装。当前 APK 为本地未签名构建，正式分发请使用你自己的
OpenWrt 包签名流程。

```sh
cd dist/current/aarch64_generic   # 或 x86_64
sha256sum -c SHA256SUMS
apk add --allow-untrusted \
  ./capture-manager-0.2.21-r1.apk \
  ./luci-app-capture-manager-0.2.21-r1.apk \
  ./luci-i18n-capture-manager-zh-cn-0.2.21-r1.apk
```

离线环境可使用 `--no-network --repositories-file /dev/null`；需要系统已有
`procd`、`rpcd`、`uci`、`ubus`、`ca-bundle`、`firewall4`、`nftables-json`
以及 LuCI。

### IPK / OpenWrt SDK 构建

`capture-manager/Makefile` 与 `luci-app-capture-manager/Makefile` 按 OpenWrt
feed 惯例编写。OpenWrt 23.05/24.10 通常使用 `golang/host`，25.12 使用
`golang1.27/host`（未设置 `CM_PREBUILT_DIR` 时自动检测）：

```sh
# 在 OpenWrt 23.05/24.10 或 25.12 的 buildroot/SDK 中：
cp -r capture-manager luci-app-capture-manager package/
make defconfig
make package/capture-manager/compile V=s
make package/luci-app-capture-manager/compile V=s
```

产物根据目标版本位于 `bin/packages/<arch>/{base,luci}/`，格式为 ipk 或 apk。
当前工作区没有完整 SDK/buildroot，因此完整 ipk/SDK 构建未实测，详见
[REPORT.md](REPORT.md) 的未验证项。

### 本地可复现 APK 构建

```sh
sh tools/build-apk.sh arm64
sh tools/build-apk.sh amd64
# 输出：dist/current/{aarch64_generic,x86_64}/
```

需要 Go 1.23+、C 编译器（未设置 `PO2LMO` 时编译仓库内 `tools/po2lmo`）、
Docker 与 `alpine:3.23` 镜像。`SOURCE_DATE_EPOCH` 默认固定。

## 配置

UCI 配置位于 `/etc/config/capture-manager`（权限 `0600`），默认关闭服务、
无设备，但默认开启鉴权：

| 选项 | 默认值 | 说明 |
| --- | --- | --- |
| `capture-manager.main.enabled` | `0` | 启动管理/抓包服务。 |
| `capture-manager.main.capture_enabled` | `0` | 启用实际 DNAT 与 TLS 抓包（需 `enabled=1`）。 |
| `capture-manager.main.port` | `18090` | MCP 回环监听端口。 |
| `capture-manager.main.proxy_port` | `28180` | 每设备代理监听起始端口（+0..255）。 |
| `capture-manager.main.lan_interface` | `br-lan` | 按 MAC DNAT 匹配的 LAN 入口接口。 |
| `capture-manager.main.domain_presets` | `jd.com,3.cn,xijiu.com` | 逗号分隔的公共示例域名，用于 LuCI 设备/脚本编辑器的下拉建议。可自由修改或清空；预设本身不会触发抓包，只有加入设备或脚本后才会生效。无效项会被忽略，重复项会合并。 |
| `capture-manager.main.retention_days` | `100` | flows/script_runs 保留天数（1–3650）。 |
| `capture-manager.main.db_type` | `sqlite` | `sqlite` 或 `postgres`。 |
| `capture-manager.main.db_path` | `/var/lib/capture-manager/capture.sqlite` | SQLite 绝对路径。 |
| `capture-manager.main.pg_host` | 空 | PostgreSQL 主机（`db_type=postgres` 时）。 |
| `capture-manager.main.pg_port` | `5432` | PostgreSQL 端口。 |
| `capture-manager.main.pg_dbname` | 空 | 独立 PostgreSQL 数据库名。 |
| `capture-manager.main.pg_user` | 空 | PostgreSQL 用户。 |
| `capture-manager.main.pg_secret` | 空 | 可选数据库密码；不会由 RPC 返回或写入日志。 |
| `capture-manager.main.pg_sslmode` | `verify-full` | 推荐 `verify-full`；仅隔离测试可用 `disable`。 |
| `capture-manager.main.auth_enabled` | `1` | `1`（默认，配置项缺失时也按 1）：MCP 要求 Bearer Token，未配置有效 token 时返回 401 拒绝；LuCI 界面始终要求 LuCI 登录与 ACL。`0` 只显式关闭 MCP 鉴权；不安全，仅限隔离测试（LuCI 显示警告）。 |
| `capture-manager.main.panel_key` | 空 | MCP Bearer Token（至少 12 字节；推荐 32 随机字节 / 64 位十六进制）。为空或不足 12 字节时 `/mcp` 一律返回 401，不会放行；LuCI 界面仍受 LuCI 登录保护。可在 LuCI 点击生成或用 `openssl rand -hex 32` 生成/轮换；保存在 `0600` UCI，不由 RPC 返回或写入日志。 |
| `capture-manager.main.mcp_token` | 空 | 可选 `panel_key` 别名；两者同时设置时 `panel_key` 优先。 |
| `capture-manager.main.save_id` | 空 | UI 保存/生效确认随机标识。 |

设备/域名列表与脚本存于所选数据库而不是 UCI：这样策略与 flows、脚本元数据
在同一事务/存储中，天然支持 SQLite/PostgreSQL 双后端，并避免 LuCI 与 MCP
两处重复编辑配置。可在 LuCI「服务 → Capture Manager」或 MCP 中增删设备与
域名。

在 LuCI 中，**添加设备**提供「局域网设备」下拉：后端合并
`/tmp/dhcp.leases`、内核邻居表与 `ip neigh show`（按 MAC 去重，优先 DHCP
主机名与 IPv4）。点选后自动填入名称与 MAC，仍可手动修改；没有租约/邻居时
也可直接手工输入。域名输入框旁的建议下拉分组显示已有设备/脚本域名、可编辑
的 `domain_presets` 预设以及最近 100 条 flow 中出现过的主机；点选会追加到
逗号分隔输入框，也可以输入任意其他域名。只读辅助 RPC 为
`ubus call capture-manager lan_devices`。LuCI 页面只使用 LuCI 原生表单 class
（`cbi-value`、
`cbi-input-*`、`cbi-button`）和主题变量，不另建配色，自动跟随 LuCI 明暗主题
与移动端布局。

MCP 鉴权默认开启；关闭必须在 UCI 显式设置 `auth_enabled='0'`，此时能访问
回环 MCP 端口的本地进程可读取 flows（含 Cookie）并编辑脚本，LuCI 会显示风险
警告，请仅在隔离测试网络关闭，生产保持 `auth_enabled='1'`。LuCI 界面仍由
LuCI 登录与 ACL 保护。MCP Token 可在 LuCI
「设置 → 生成 MCP Token」生成，或用 `openssl rand -hex 32` 生成；轮换时生成
新 token 并在 UCI 保存/提交后执行 `ubus call capture-manager apply`，旧 token
立即返回 401，MCP 客户端需同步更新。少于 12 字节的 token 视为未配置并拒绝。

修改数据库类型、端口或 LAN 接口需要重启服务；设备、域名、脚本与
`capture_enabled` 热更新，无需重启进程。`/var` 在部分 OpenWrt 镜像上可能是
易失目录，长期历史请选择持久挂载路径或 PostgreSQL。

## CA 证书

首次启动服务时生成 `/etc/capture-manager/ca.pem` 和 `ca.key`（目录 `0700`，
私钥 `0600`，公钥证书 `0644`）。公开 CA 可通过以下位置下载：

- LuCI：**服务 → Capture Manager → 设置 → 下载抓包 CA 证书**
- RPC：`ubus call capture-manager certificate`

只在需要抓包的客户端上安装并完全信任该 CA。私钥永不离开路由器，也不由 MCP
或 LuCI 提供。轮换 CA：停服，备份/移走两个 CA 文件，再启动生成新 CA，
并在客户端重新安装公钥。不要把私钥或客户端信任库提交到代码库。

## LuCI 管理界面与 MCP

原生管理入口是 LuCI 的「服务 → Capture Manager」。它不是 iframe，也不依赖
独立 Web 端口：菜单和 rpcd 方法由 LuCI 登录及
`luci-app-capture-manager` ACL 保护。`read` ACL 可查看状态、无敏感信息的
设置、证书、局域网设备建议和列表摘要；修改策略/脚本，以及读取完整 flow
详情、脚本源码、运行记录 result/error 都需要 `write` ACL。

MCP 默认只监听 `127.0.0.1:18090`，只提供 `POST /mcp`；其他路径返回 404。
MCP 使用 streamable HTTP，请求头需要
`Accept: application/json, text/event-stream`。

MCP 鉴权默认开启（`auth_enabled=1`），要求
`Authorization: Bearer <token>`；token 来自 UCI `panel_key`（或 `mcp_token`
别名，`panel_key` 优先），至少 12 字节。无 token、token 错误或尚未配置有效
token 时均返回同一通用 401 与 `WWW-Authenticate: Bearer`，不会放行；token
匹配使用常量时间比较。LuCI 会话不能访问 MCP，Bearer Token 也不能替代 LuCI
界面权限。

`auth_enabled=0` 是显式关闭项，只关闭 MCP 鉴权；LuCI 界面仍由 LuCI 登录与
ACL 保护。LuCI 在取消勾选时显示警告，仅可在隔离测试网络使用。UCI 缺少
`auth_enabled` 时按 `1` 处理。

14 个工具：`list_devices`、`get_device`、`create_device`、`update_device`、
`delete_device`、`search_flows`、`get_flow`、`get_policy`、`get_status`、
`list_scripts`、`create_script`、`update_script`、`delete_script`、
`list_script_runs`。

LuCI「服务 → Capture Manager」通过 rpcd/ubus 调用同一管理后端（页面不嵌入
任何凭据），提供服务/抓包/存储状态卡片、服务设置（含数据库类型与连接参数、
密码掩码输入、MCP 鉴权开关与 token 生成、保留期/端口、域名建议预设）、设备/
域名/脚本编辑、抓包 CA 与数据库 CA 下载，以及最近抓包记录详情和脚本运行
记录详情。

## JavaScript flow API

脚本在嵌入式 `goja` VM 中针对每条真实 flow 运行，没有 `report()` 宿主分发，
上报统一使用 `$httpClient`。

| API | 说明 |
| --- | --- |
| `flow` | `id`、`device_id`、`host`、`sni`、`method`、`path`、`status`/`status_code`、`url`、`req_headers`、`resp_headers`、`req_body`、`resp_body`（以及 `request_*`/`response_*` 别名）、`fixture`、`decrypted`。头与正文按收到的内容保存；gzip/deflate/br/zstd 响应先解码再给脚本和存储。 |
| `$httpClient.get/post/put/patch/delete/head(urlOrOptions, callback)` | 支持 `url`、`headers`、`body`、`timeout`（秒）与 `timeout_ms`（毫秒；默认 5 秒、上限 10 秒）。对象/数组 body 自动序列化为 JSON，并补 `Content-Type: application/json`（显式头优先）。回调同步执行 `(err, response, data)`，`response` 含 `status`、`headers`、`truncated`；无回调时返回 `{status, headers, data, truncated, error}`。默认 `User-Agent` 为 `capture-manager-script/1.0`；响应超过 1 MiB 时截断并标记 `truncated: true`。脚本属于受信任管理员代码，http/https 目标允许回环、私有局域网、链路本地和公网接收端。 |
| `$persistentStore.read(key)` / `.write(value, key)` | 每脚本私有持久存储，最多 64 键、每值 4 KiB，仅在脚本运行成功时提交。 |
| `$notification.post/notify(...)` | 将有界文本写入脚本运行结果，不产生网络副作用。 |
| `log(...)`、`console.log/warn/error(...)` | 追加到运行结果。 |
| `$done(value)` | 返回第一个参数，无参数时返回 `undefined`，不会终止脚本。 |

0.2.2 起，`script_runs.result` 先记录日志，再追加脚本的最终值（包括 IIFE
`return` 的字符串，`null` 和 `undefined` 除外）。正常结束但没有输出也算成功。
未捕获的异常、回调抛出、超时或取消单独写入 `error`；失败的运行不会提交
`$persistentStore` 写入。`ok` 只表示脚本执行状态，不能证明外部操作成功。

本地示例（结果为 `skip: no change`）：

```javascript
(function () {
  return "skip: no change";
})();
```

脚本属于受信任管理员代码：`$httpClient` 有意允许回环、私有局域网、链路本地
和公网 HTTP/HTTPS 目标，以保证现有本地/局域网接收端上报脚本继续工作。脚本
可以读写私有持久存储并读取真实 flow 请求头/正文；请只安装已审查脚本，不要
把凭据写入脚本或示例。

## 改写脚本

脚本分三种类型：旁观（默认，抓包后运行）、`http-request`、`http-response`
（照小火箭式，同步在转发路径上）。改写脚本通过 `$request` / `$response`
看数据，用 `$done({headers, body, url})` / `$done({headers, body, status})`
返回修改。超时 3 秒、正文上限 1 MiB；超时/出错/超限时原样转发（fail-open）。

## 保留期与内存护栏

- 默认保留 100 天（可配 1–3650），启动及每小时清理 `flows`、`script_runs`。
- 查询最多返回最新 500 条。
- 大于 1 MiB 的响应流式转发、不缓存不入库；入库正文采样上限 1 MiB；流量列表只返回 2 KiB 正文预览，全文走单条查询。
- 不运行 mitmweb，无额外代理 Web UI。
- `procd` 设置 `GOMEMLIMIT`（manager `96MiB`、watchdog `32MiB`）与
  `GOMAXPROCS=2`，是 Go 运行时指导值而非严格总内存硬上限。

## 存储选型与迁移

默认 SQLite：内嵌、零守护进程、纯 Go，适合路由器；PostgreSQL 作为已有部署
和大流量历史的可选后端。两者共用同一组表：`devices`、`scripts`、
`script_store`、`flows`、`script_runs`，建表、flow/脚本入库、LuCI/MCP 查询、
保留期清理均已验证。旧配置不做隐式兼容；迁移步骤、导入器与回滚见
[`tools/migrate/migrate.md`](tools/migrate/migrate.md)。未修改旧数据库和旧
`cdle/capture-manager` 私有库。

## mitmproxy 依赖结论

检查的 OpenWrt 25.12 `aarch64_generic` 官方 base/packages 索引快照中没有
`mitmproxy` 包（见 `evidence/platform.log`）。本插件用 Go 实现透明代理、
选择性 TLS 终结与原始直通，不引入 Python/mitmproxy 运行时，依赖仅为 OpenWrt
常规组件与 `nftables-json`。

## 安全说明

- 默认关闭服务、默认不抓包、默认无设备、默认开启鉴权；只抓管理员配置的 MAC
  与明确域名。
- 未列域名按原始字节直通；IPv4 与 IPv6 的 TCP 80/443 走抓包，双向支持 HTTP/2；UDP/QUIC 直接绕过
  抓包路径（不会被破坏）。
- CA 私钥 `0600`、目录 `0700`，私钥不提供下载。
- LuCI 界面由 LuCI 登录和 `read`/`write` ACL 保护；完整 flow 详情、脚本源码、
  运行记录 result/error 需要 `write` ACL，列表摘要不包含敏感字段。
- MCP 仅回环并校验本机 Host/Origin。MCP 鉴权默认开启并要求独立 Bearer Token；
  LuCI 会话与 MCP token 不能互相替代。token 匹配使用常量时间比较，未配置或
  不足 12 字节的 token 一律 401 拒绝。所有 401 使用通用提示，不泄露 token 或
  配置状态。
- 关闭 MCP 鉴权必须显式配置 `auth_enabled=0`，LuCI 与本文均给出风险警告；仅在隔离
  测试网络可关闭，生产保持 `auth_enabled=1`。
- `pg_secret`/`panel_key`/`mcp_token` 保存在 `0600` UCI，不出现在状态 RPC 或
  日志；脚本与 JSON 示例不含真实凭据。PostgreSQL 推荐独立空库和 `verify-full`。
- flow 保存真实请求/响应头（包括 `Cookie` 和 `Set-Cookie`）。LuCI `read`
  用户只能看到无敏感信息的列表摘要；LuCI `write` 用户和授权 MCP 调用者可读取
  完整 flow。若显式设置 `auth_enabled=0`，能访问回环 MCP 端口的本地进程可读取
  Cookie 并编辑脚本。请仅在可信局域网使用，严禁将 MCP 暴露到公网或不可信
  网络。
- 脚本具有路由器网络访问能力，`$httpClient` 可访问回环、局域网、链路本地和公网目标；只执行已审查脚本，不要把 MCP 端口经公网反代。
- 代码、文档与示例不含家庭内网 IP/MAC/域名或 token。

## 测试与复现

```sh
sh tools/verify.sh                         # gofmt 检查、go vet、go test、go mod verify
node tools/lint-js.mjs
sh tools/audit-sensitive.sh
CM_TEST_PG_PORT=55432 sh tools/verify.sh   # SQLite + PostgreSQL 原生测试

QEMU_RESERVED_VA=64G node tools/smoke.mjs arm64
node tools/smoke.mjs amd64
CM_EVIDENCE_DIR="$PWD/evidence/luci-0.2.21" NODE_PATH=/path/to/playwright-core/node_modules \
  node tools/luci-smoke.mjs

DB=sqlite   sh tools/chain-e2e.sh
DB=postgres sh tools/chain-e2e.sh
```

LuCI Chrome 冒烟测试会在隔离 OpenWrt rootfs 中安装最终 APK，写入测试 DHCP
租约，打开中文页面，检查局域网设备自动填充、域名建议分组（已有域名/预设/
最近 flow 主机）、预设保存生效、明暗主题切换、移动端无横向溢出、鉴权控件
与配置保存确认；截图输出到 `evidence/luci-0.2.21/`。

真实链路脚本在隔离 Docker/OpenWrt x86_64 rootfs 中安装 APK，创建 LAN/WAN
双网络，使客户端经真实 MAC DNAT 到插件代理，验证名单域名解密入库、非名单
SNI 原始直通且不入库、80 端口、CA 下载与权限、`$httpClient` 向 LAN 与路由器
回环接收端上报、IIFE 返回值写入 `script_runs.result`、回调错误写入
`script_runs.error`、`$persistentStore`、MCP、热更新延迟、连续流量零断连和
进程 SIGKILL fail-open；0.2.21 起还验证 LuCI 会话与 MCP Bearer Token 鉴权矩阵。
鉴权矩阵包括：新装默认 `auth_enabled=1`、未配置 MCP token 时拒绝、两种凭据
不能互替、通用 401 不泄露信息，以及 MCP token 热轮换。
详细数据、限制与未验证项见 [REPORT.md](REPORT.md)。

## 许可证

根项目 MIT，见 [LICENSE](LICENSE)；构建工具 `tools/po2lmo/` 为 Apache-2.0，见
其目录内 LICENSE。
