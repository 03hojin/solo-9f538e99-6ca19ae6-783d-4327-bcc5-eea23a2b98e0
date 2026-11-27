# 内网 DNSSEC Ed25519 ZSK 换钥演练台

用 **Flask + dnspython + cryptography** 实现的三进程 DNSSEC 换钥演练系统：

- `auth`：独立权威进程，提供 **UDP DNS** 与 HTTP 管理接口，使用持久卷保存区、密钥、阶段、首次生效时刻和演练时钟。
- `admin`：Flask 管理网页与编排器，通过 **HTTP 逐阶段发布** 到权威端，使用独立持久卷保存计划、账本和待恢复操作。
- `client`：独立 UDP 缓存/验签/试查服务，使用第三个持久卷保存 DNSKEY 与 A/RRSIG 两类缓存。

样例区为 `roll.test.`，其中 `www.roll.test.` 有 **20 条同名 A 记录**（`10.20.0.1`–`10.20.0.20`）。KSK 固定为演示信任锚，只轮换 Ed25519 ZSK。

## 快速开始

```bash
docker compose up --build
```

打开：

- 管理/换钥页：<http://localhost:8080/>
- 客户端缓存与验签页：<http://localhost:8082/>
- 权威端状态：<http://localhost:8081/state>
- UDP DNS：`127.0.0.1:5353/udp`

例如：

```bash
dig @127.0.0.1 -p 5353 www.roll.test A
dig @127.0.0.1 -p 5353 roll.test DNSKEY
```

管理页填写：

1. DNSKEY TTL（秒）
2. A/RRSIG TTL（秒）
3. 完整 UDP/DNS 应答字节上限
4. 从开始时刻计算的撤旧期限（秒）

然后点击“校验并开始/重置演练”，再用时钟按钮推进并自动发布到点阶段。

## 换钥阶段与缓存安全性

系统采用 **Pre-publish + TTL 等待 + 撤旧**，不使用会增大应答的双 RRSIG：

| 阶段 | DNSKEY RRset | `www` 的 A/RRSIG |
|---|---|---|
| `original` | KSK + 旧 ZSK | 旧 ZSK 签名 |
| `prepublished` | KSK + 旧 ZSK + 新 ZSK | 仍由旧 ZSK 签名 |
| `swapped` | KSK + 旧 ZSK + 新 ZSK | 改用新 ZSK 签名 |
| `retired` | KSK + 新 ZSK | 新 ZSK 签名 |

设 DNSKEY TTL 为 \(D\)，A TTL 为 \(A\)，边界余量为 1 秒：

- `prepublished → swapped` 最早在首次预发布生效后 \(D+1\) 秒，确保只含旧 ZSK 的 DNSKEY 缓存已到期。
- `swapped → retired` 最早在切换实际生效后 \(A+1\) 秒，确保只含旧 ZSK 签名的 A/RRSIG 缓存已到期。

因此可能同时未过期的组合只有：

- 旧 DNSKEY × 旧 A/RRSIG：旧 ZSK 可验；
- 双 DNSKEY × 旧 A/RRSIG：旧 ZSK 可验；
- 双 DNSKEY × 新 A/RRSIG：新 ZSK 可验；
- 新 DNSKEY × 新 A/RRSIG：新 ZSK 可验。

“旧 DNSKEY × 新签名”和“新 DNSKEY × 旧签名”这两种密码学上不成立的组合，分别被 DNSKEY TTL 等待和 A TTL 等待在时间上排除。自测中包含完整跨阶段矩阵。

## 实测报文大小

Ed25519 公钥和签名长度固定，当前 dnspython 编码下实测：

| 阶段 | DNSKEY+RRSIG 完整 DNS 应答 | A(20)+RRSIG 完整 DNS 应答 |
|---|---:|---:|
| `original` | 228 B | **456 B** |
| `prepublished` | 276 B | **456 B** |
| `swapped` | 276 B | **456 B** |
| `retired` | 228 B | **456 B** |

所以默认上限 512 B 可行；`udp_cap=455` 会报“最大应答 456 B 超过上限”，且不会修改原区。页面同时显示加 8 字节 UDP 头后的数据报长度。

若参数或期限不可行，管理端不调用第一阶段发布，权威端继续保持 `original`，页面和账本给出具体原因。运行中若故障/延迟导致无法在撤旧期限前完成 A TTL 安全等待，编排器会保持当前实际阶段并给出 hold 原因，不发布不安全的 `retired`。

## 信任锚与真实验签

固定 KSK 由以下演示种子确定性生成：

```text
SHA256("intranet-dnssec-rollover-demo/fixed-ksk/v1")
```

- 算法：Ed25519 / DNSSEC algorithm 15
- Flags：257（KSK + SEP）
- 当前固定 key tag：`56296`

客户端内置同一固定信任锚。验签不是状态模拟：代码按 RFC 4034 构造 canonical RRset 和 RRSIG signed data，再用 `cryptography` 的 `Ed25519PublicKey.verify()` 实际验证；同时调用 `dns.dnssec.validate()` 做 dnspython 原生交叉验证：

1. 用 KSK 验证 DNSKEY RRset 的 RRSIG；
2. 从缓存 DNSKEY 中按 key tag/algorithm 找 ZSK；
3. 用该 ZSK 验证 A RRset 的 RRSIG；
4. 固定信任锚公钥指纹/公钥必须出现在 DNSKEY RRset 中，避免只信任任意 DNSKEY。

KSK 私钥固定在源码中只是为了让所有容器和测试拥有一致信任锚；这是演示取舍，不是生产 KMS/HSM 方案。

## 缓存与演练时钟

权威端持久保存整数“演练时刻”。管理端和客户端都从 `http://auth:8081/state` 读取该时刻，因此：

- 推进时钟不需要真实等待 TTL；
- 缓存保存 `fetched_at`、原始 `ttl`、`expires_at`；
- 只有 `drill_now >= expires_at` 时才经 UDP 重查；
- 管理进程停止时，仍可直接调权威端 HTTP 推进时钟，并通过客户端 UDP/HTTP 试查；
- 缓存到期时间不随管理进程或容器重启改变。

客户端把完整 UDP 原始报文以 Base64 写入 `/data/client-cache.json`，重启后仍可按原时刻判断到期。

## 故障注入与中断恢复

管理页第 3 栏支持：

- **模拟阶段不生效**：权威端收到请求但拒绝且不落盘，阶段不变；清除故障后点“立即对账/自动接续”即可。
- **生效后丢回执（一次）**：权威端先持久化目标阶段和首次生效时刻，再通过设置 `SO_LINGER(0)` 并关闭 Werkzeug 原始 socket 模拟回执丢失；管理端记录“回执/传输丢失”，之后以权威端状态为准。
- **SIGKILL 中止管理进程**：页面按钮在 0.25 秒后向当前管理进程发 `SIGKILL`。Compose 中管理服务设置为不自动重启，便于观察停机；恢复用：

```bash
docker compose start admin
```

也可以直接用 Docker：

```bash
docker compose kill admin
# 管理端停机期间：
curl -X POST http://localhost:8081/clock/advance \
  -H 'Content-Type: application/json' -d '{"seconds":5}'
curl -X POST http://localhost:8082/api/probe \
  -H 'Content-Type: application/json' -d '{}'
# 恢复：
docker compose start admin
```

管理端启动时会重试连接权威端并自动对账。权威端的 `phase` 与 `first_effective` 是唯一事实源；已生效阶段使用 `setdefault` 保留第一次时刻，重复 `/publish` 为幂等 ACK，不会把同一阶段计算两次。

## 持久卷

`docker-compose.yml` 创建：

- `auth-data` → `/data/auth-state.json`：固定/生成密钥、区参数、当前阶段、每阶段首次生效演练时刻、时钟、发布记录、故障模式。
- `admin-data` → `/data/admin-state.json`：已接受参数、待发布操作、最近权威状态、判断结果和操作账本。
- `client-data` → `/data/client-cache.json`：DNSKEY 与 A/RRSIG 的原始 UDP 报文缓存及原始到期时刻。

`docker compose down` 保留命名卷；`docker compose down -v` 会删除它们并重新生成非固定 ZSK（固定 KSK 不变）。

## 自测

脚本：`scripts/selftest.py`。

在已安装依赖的主机上：

```bash
pip install -r requirements.txt
python scripts/selftest.py all
```

Compose 启动后也可在管理容器内运行：

```bash
docker compose exec admin python scripts/selftest.py all
```

该脚本的 E2E 部分会自行启动真实的 `auth_dns.app`、`admin_web.app`、`client_resolver.app` 子进程，使用：

- 临时持久卷目录；
- 本机空闲 HTTP/UDP 端口；
- 真实 UDP DNS 查询；
- 真实 HTTP 发布、故障注入和 SIGKILL；
- 进程重启与对账。

本次实现后的实测结果：

```text
SELFTEST SUMMARY: 55 passed, 0 failed
```

覆盖：

- 4 个阶段的 DNSKEY/A 报文大小和 Ed25519 验签；
- 16 个跨阶段 DNSKEY × A 组合的安全矩阵；
- TTL 到期前命中缓存、到期后才 UDP 重查；
- DNSKEY 与 A 分别按各自原始时间到期；
- 455/456/512 字节限额边界和 20 条 A；
- 初始限额/期限无解时保留 `original`；
- “阶段不生效”、“生效后丢回执”两类发布故障；
- SIGKILL 管理进程；
- 管理端停机时权威端继续应答、时钟可推进、缓存按原时刻到期；
- 重启管理端后按权威端实际阶段和首次生效时刻接续；
- 重启权威进程后从持久卷恢复阶段和首次生效时刻；
- 已生效阶段不重复计数；
- 延迟导致无法安全撤旧时保持当前阶段并报告原因。

## 主要 HTTP API

管理端 `:8080`：

- `POST /api/plan/check`
- `POST /api/rollover/start`
- `POST /api/clock/advance`
- `POST /api/reconcile`
- `POST /api/fault`
- `POST /api/probe`
- `POST /api/reset`
- `POST /api/admin/abort`
- `GET /api/state`
- `GET /api/anchor`

权威端 `:8081`：

- `GET /state`
- `GET /trust-anchor`
- `GET /sizes`
- `POST /plan/check`
- `POST /rollover/start`
- `POST /publish`
- `POST /clock/advance`
- `POST /fault`
- `POST /reset`

客户端 `:8082`：

- `POST /api/probe`，body 可传 `{"force":"dnskey|a|both"}`
- `POST /api/clock/advance`
- `GET /api/cache`
- `POST /api/cache/clear`
- `GET /api/anchor`

## 已核对的改动

- Python 模块全部通过 `compileall`。
- `scripts/selftest.py all`：55 项全部通过。
- `docker-compose.yml` 已用 YAML 解析器核对服务和卷结构。
- 管理页与客户端页均通过 Flask test client 渲染检查。

## 实测限制 / 缺项

- 当前执行环境没有 Docker CLI/daemon，因此未能在这里实际执行 `docker compose up --build`；已做 Compose YAML 结构校验，并用等价的三个本地真实进程完成 E2E。
- 使用 Flask/Werkzeug 开发服务器，适合演练，不是生产级高并发 DNS/HTTP 服务。
- 未实现 TCP/53、EDNS 协商、区域传送、父区 DS 发布或与 BIND/Unbound 的完整互操作认证；报文遵循 DNS/DNSSEC wire 格式并用 dnspython 解析。
- RRSIG 有效期设置为约 10 年，以避免演练时钟大幅推进时被 RRSIG 自身过期干扰；本演练的时间约束聚焦 TTL 缓存和撤旧期限。
- 固定 KSK 种子和卷内 ZSK 私钥仅用于演示；生产应使用 HSM/KMS、密钥分片、审计和加密备份。
- “丢回执”是在权威端提交并持久化后通过本机 socket RST 模拟，不是真实物理网络丢包。
