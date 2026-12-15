# OpenShell Credential Bridge 凭证桥

[![CI](https://github.com/AIAgentRuntime/openshell-credential-bridge/actions/workflows/ci.yml/badge.svg)](https://github.com/AIAgentRuntime/openshell-credential-bridge/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

**中文**: README.zh-CN.md · **English**: [README.en.md](README.en.md) · **目录 / Contents**:
[前提](#安装前提) · [安装](#在-kubernetes-上安装) · [用法](#用法) ·
[三条链路](#三条凭证链路) · [配置](#配置参考) · [本地开发](#本地开发) ·
[故障排查](#故障排查)

OpenShell Credential Bridge 是 [OpenShell v0.1.11](https://github.com/ai-openshell/openshell/tree/v0.1.11)
的**外部凭证驱动**（credential driver）。Gateway 在 Pod 内通过一个 Unix socket 加载
`credential-bridge` 这一个驱动。Vault 里的值按需读取，只保存在有上限的内存缓存里，
**不会进入数据库**。

## 它做什么

Provider 里存的不是密钥本身，而是一个**不透明引用**：

```sh
openshell provider create --name ado-user1 --type azure-devops \
  --credential 'ADO_ACCESS_TOKEN=hcv:secret/data/tenant-a/ado/user1#pat'
```

`hcv:<mount>/data/<逻辑路径>#<字段>` 就是 KV v2 的 data 路径（去掉 `/v1/`，保留 `data/`）
加一个顶层字符串字段。沙箱真正需要这个凭证时，Gateway 通过 socket 问 Bridge；Bridge 先查
白名单，再用**该 workspace 自己的 Vault 身份**只读那一个字段，把值返回去。全程不落盘、
不写 Gateway 数据库、不写日志。

谁能动什么，由三层配置决定：

| 层级 | 配置项 | 管什么 |
| --- | --- | --- |
| 进程级上限 | `vault.allowedPrefixes` | 驱动愿意尝试哪些 mount/路径。这是粗粒度的预过滤，**不是**租户隔离边界。 |
| 每 workspace 身份 | `vault.auth.roles` | 每个 workspace 用自己的 Vault role，让 **Vault 自己的 policy** 来划边界。见[一个 Gateway 多个 workspace](#一个-gateway-多个-workspace)。 |
| 每租户收窄 | `PUT /api/v1/tenants` | 通过 API 接入的 namespace 只能解析自己 mapping 推导出的前缀。见[租户映射](#租户映射运行时-api)。 |

## 该看哪一节

| 我想…… | 去看 |
| --- | --- |
| 先在本机跑起来，不碰集群 | [本地开发](#本地开发) |
| 装进真实的 Gateway | [在 Kubernetes 上安装](#在-kubernetes-上安装) |
| 用 Bridge 管理的 `private_key_jwt` | [Bridge-managed private_key_jwt](#bridge-managed-private_key_jwt) |
| 弄清三条凭证链路的关系 | [三条链路的关系](#三条凭证链路) |
| 查某个配置项 | [配置参考](#配置参考) |
| 装坏了要恢复 | [故障排查](#故障排查) |

## 安装前提

下面六条缺一不可：

1. **一个要打补丁的 Gateway。** 记下它的名字、类型（Deployment 还是 StatefulSet）和容器名 ——
   chart 是通过 `gateway.workloadName` / `gateway.containerName` 按名字打补丁的。Bridge 注入的是
   **原生 sidecar**（native sidecar），所以要求 Kubernetes 1.29+ 且开启原生 sidecar。
2. **Helm 3，不是 Helm 4。** Helm 3 的 `--post-renderer` 接受可执行文件路径；Helm 4 只把它当
   插件解析，会报 `plugin: {Name: … Type:postrenderer/v1} not found`。
3. **`kubectl`**，chart 的 post-renderer 要在它上面跑 `kustomize`。
4. **一把 KEK**：一个已存在的 Secret，里面是**正好 32 个原始随机字节**。驱动用 `io.ReadFull`
   读进 33 字节缓冲区，所以 hex、base64、结尾换行、`--from-literal` 都会失败并报
   `invalid credential encryption key`。必须从二进制文件创建：
   `kubectl -n openshell create secret generic my-kek --from-file=kek=/secure/kek`。
5. **一个 Vault Kubernetes auth role**（或者决定改用 `reader.backend: files`），绑定到 Gateway
   Pod 精确的 namespace 和 ServiceAccount，audience 与 chart 投影的一致
   （`vault.auth.jwtAudience`，默认 `vault`），并且只在允许前缀下有 KV v2 `read` 权限。
   不需要 list、write、watch。
6. **一个存储后端**：`sqlite`（默认，需要一块租户独占的 PVC）、`postgres`（从 Secret 挂载
   DSN 文件）或 `memory`（磁盘上什么都不留，重启即丢）。Gateway 只用一个活跃副本，关掉自动扩缩容。

如果要启用 Bridge 管理的 `private_key_jwt` 或 `vaultInject`，还需要一个 Gateway 认可的客户端
mTLS Secret（`gatewayClient.existingSecret`）以及 `gateway.fsGroup`，让非 root 的 Bridge 能读它。
见 [Bridge-managed private_key_jwt](#bridge-managed-private_key_jwt) 和 [租户映射](#租户映射运行时-api)。

## 在 Kubernetes 上安装

两条 helm 命令，顺序不能反。chart 自己不会跑驱动 —— 驱动跑在 Gateway Pod 里面，所以第 2 步
必须通过 post-renderer 重新渲染 Gateway。

### 0. 写自己的 values 文件

从 `charts/openshell-credential-bridge/examples/bridge-values.yaml` 改起：

```yaml
vault:
  address: https://vault.example.com:8200
  allowedPrefixes:
    - mount: secret
      prefix: tenant-a/          # 结尾带斜杠 = 整个目录
  auth:
    role: team-a-openshell       # 已存在的 Vault role，绑定 Gateway 的 SA
    jwtAudience: vault
  tls:
    existingConfigMap: vault-ca  # 只有私有 CA 才需要；公网证书就删掉这两行
    key: ca.crt

storage:
  allowManaged: true             # Gateway 自己生成的凭证（SSH host key、OAuth）必须开
  encryption:
    existingSecret: tenant-a-bridge-kek   # 那把 32 字节 KEK

gateway:
  workloadName: openshell        # 你的 Gateway Deployment 或 StatefulSet
  containerName: openshell-gateway
```

两个坑：`vault.tls.existingConfigMap` 是**只挂载、不创建** —— 这个 ConfigMap 必须已经存在于
Gateway 所在 namespace。另外 `prefix: "*"`、`prefix: ""` 必须加引号，YAML 里不加引号的 `*`
不是字符串。

### 1. 安装 Bridge，并且只对空库做一次初始化

```sh
chart=charts/openshell-credential-bridge
helm upgrade --install bridge "$chart" -n openshell -f bridge-values.yaml \
  --set storage.initialize=true --wait --wait-for-jobs
```

`--init-storage` 是**唯一**会写 schema 的步骤。它只对全新的空库跑一次，跑完立刻关掉，
免得以后每次 upgrade 都重跑：

```sh
helm upgrade bridge "$chart" -n openshell -f bridge-values.yaml \
  --set storage.initialize=false
```

这个 Job 只挂载配置、KEK 和 SQLite PVC（或 Postgres DSN）；它没有 socket、不挂 ServiceAccount
token、也不访问 Vault。`memory` 后端不需要初始化。

**不要**拿它去初始化已经有 handle 的库。正常启动时，驱动会故意拒绝缺库、schema 不对、
KEK 不对这几种情况 —— 这就是 fail-closed 的设计。数据库或 KEK 丢了，就去恢复配套的备份；
不要给在跑的租户初始化一个新库，也不要把已有 handle 的 Gateway 指向一个新 store。

### 2. 通过 post-renderer 安装 Gateway

```sh
helm upgrade --install openshell oci://quay.io/ai-openshell/charts/openshell \
  --version 0.1.11 -n openshell \
  -f "$chart/examples/openshell-values.yaml" \
  --post-renderer "$chart/post-renderer/inject-sidecar.sh" \
  --post-renderer-args bridge --post-renderer-args "$chart" \
  --post-renderer-args=-f --post-renderer-args=bridge-values.yaml
```

这几个参数要仔细看，两种写法都是必需的：

- Bridge 的 values 必须写成 **`--post-renderer-args=-f --post-renderer-args=<文件>`**，并且放在
  位置参数（chart）之前。单独一个 `-f` 会把下一个 token 吃掉；而位置参数后面再跟位置参数，
  会被当成仓库引用（`"helm upgrade" requires 2 arguments`）。
- renderer 会用这同一份 values **重新渲染 Bridge chart**，所以它必须和安装 Bridge 时用的是
  同一份。
- 以后**每次**升级 Gateway 都要重跑这条命令。没有别的机制会重新注入 sidecar。

Gateway 自己也要被告知「用这个驱动、走 socket」，`examples/openshell-values.yaml` 就是这么写的：

```yaml
gatewayConfig:
  openshell.gateway:
    credential_drivers: [credential-bridge]
    default_credential_driver: credential-bridge
  openshell.credential_drivers.credential-bridge:
    transport: uds
    socket_path: /run/openshell/credential-bridge.sock
```

只在 `credential_drivers` 里写驱动名是不够的 —— 没有 `transport = "uds"` / `socket_path`
这张表，Gateway 会拒绝它。`startup_timeout_secs` 属于 `command` 传输方式，用在 `uds` 上会被拒。

### 3. 验证

```sh
kubectl -n openshell get pod <gateway-pod>            # 2/2，两个容器都 Ready
kubectl -n openshell logs <gateway-pod> -c credential-bridge
kubectl -n openshell exec <gateway-pod> -c credential-bridge -- \
  /openshell-credential-bridge --probe-socket /run/openshell/credential-bridge.sock
```

sidecar 正常启动应该看到：

```
{"level":"INFO","msg":"credential driver ready","reader_backend":"vault","fail_fast":false}
{"level":"INFO","msg":"credential driver listening"}
```

sidecar 自己的探针本来就在跑 `--probe-socket`，所以容器 `Ready` 就意味着驱动接受了配置、
打开了 store、绑上了 socket。稳定状态下 Gateway 会不停轮询它，日志里是
`{"rpc":"GetCapabilities","code":"OK",…}`。

一份真实两节点集群的完整记录（包括哪些验证过、哪些没有）在
[`docs/gateway-install-verification.md`](docs/gateway-install-verification.md)。

### 如果 Gateway 是用 kubectl apply 装的

手工 apply 的 Gateway 没有 Helm release，第一次 `helm upgrade --install` 想接管它时，
每个已存在的对象都会报 `missing key "meta.helm.sh/release-name"`。先给每个对象加上注解 ——
Gateway chart 渲染出的每种 kind 都要，包括容易漏掉的 `Role`、`RoleBinding`、`NetworkPolicy`
和 `certgen` 的 Job —— 然后 `helm upgrade --install` 就能就地接管。之后把 Gateway 的 pod 删一次：
老 pod 还在跑的时候，Helm 不会去 reconcile 已经变了的 workload。具体命令片段在
[`docs/gateway-install-verification.md`](docs/gateway-install-verification.md)。

## 用法

### 解析 Vault 引用（`hcv:`）

```sh
openshell provider create --name ado-user1 --type azure-devops \
  --credential 'ADO_ACCESS_TOKEN=hcv:secret/data/tenant-a/ado/user1#pat'
```

格式：`hcv:<mount>/data/<逻辑路径>#<字段>`。多段 mount 也支持
（`hcv:12345/global/app/kv/data/key#key`）。**写入**这一步永远不读 Vault；**解析**那一步才读，
而且值只留在内存里。引用指向一个该 workspace 的 Vault role 读不到的路径，会在解析时被拒 ——
不是写入时被拒，因为引用只是一个路径。

引用要和白名单对得上：

```yaml
vault:
  allowedPrefixes:
    - mount: secret
      prefix: "tenant-a/"     # 结尾带斜杠 = 整个目录
```

`prefix: ""` 或 `prefix: "*"` 表示这个 mount 上所有路径（Vault 的 ACL 依然生效）；不带结尾
斜杠的前缀只精确匹配一个逻辑路径；不支持部分通配。空列表表示全部拒绝。

### 不用数据库跑

```yaml
storage:
  backend: memory     # 不要 PVC、不要 init job、磁盘上什么都不留
  allowManaged: true
  encryption:
    kekFile: /etc/credential-bridge/kek/kek
    kekId: my-key-v1
```

进程一重启，handle 和托管凭证就都没了，之后要重新创建 provider。需要状态活过重启就用 `postgres`。

### 一个 Gateway 多个 workspace

不配 `vault.auth.roles` 时，所有 workspace 都用同一个 Vault role 解析，于是任何 workspace 都能读
白名单覆盖到的任何路径。白名单只是粗过滤，不是边界。给每个 workspace 配自己的 role，让 Vault
来划边界：

```yaml
vault:
  allowedPrefixes:
    - mount: secret
      prefix: "*"          # 由 role 决定，不是这个列表
  auth:
    role: openshell-unmapped   # 未映射 workspace 的兜底；别给它任何租户路径权限
    roles:
      tenant-a: tenant-a-openshell
      tenant-b: tenant-b-openshell
```

先在 Vault 里建好 role 和 policy；每个 role 绑定同一个 ServiceAccount，各自只带自己的 policy。
每个被映射的 role 有自己独立的 token、续期和缓存，所以一个 workspace 永远拿不到另一个的缓存值。
完整的 values 文件见
[`examples/workspace-identities-values.yaml`](charts/openshell-credential-bridge/examples/workspace-identities-values.yaml)。
同样的每 workspace 边界也可以不走配置，而是在[租户映射](#租户映射运行时-api)里接入这个
namespace —— 那样同样会给它一个独立身份。

一个租户可能有多个 runtime namespace（`t-x-1-rt1`、`t-x-1-rt2`……），密钥都放在同一个租户前缀下。
把上限设在租户粒度（`prefix: "t-itamid-os-1/"`），再通过 API 接入具体 runtime 时还会**继续收窄**，
见下一节。

### 租户映射（运行时 API）

运行时接入 namespace —— 不用改 Helm，不用重启。用 `tenant.admin.existingSecret` 打开
（它为空时监听器不启动；而配了地址却没有可读的 token 文件，驱动会拒绝启动）：

| 方法 | 路径 | 行为 |
| --- | --- | --- |
| `PUT` | `/api/v1/tenants` | 整体替换租户集合。校验后密封写进 store，立即生效。 |
| `DELETE` | `/api/v1/tenants/{namespace}` | 删除一个租户：配置行、Vault 身份、缓存值。 |
| `GET` | `/api/v1/tenants` | 已配置的租户；token 会脱敏。 |
| `GET` | `/api/v1/values` | 当前内存里的值。 |

所有接口都要 `Authorization: Bearer <token>`，token 从 `server.adminTokenFile` 读。没装 token
就一律 401。监听地址绑在 loopback 或集群内网地址上，通过 `kubectl port-forward` 或
NetworkPolicy 访问。条目里还可以带 `"role"` 覆盖 Vault role；不写的话，每个租户用自己 namespace
同名的 role 去认证。

```sh
kubectl -n openshell port-forward <gateway-pod> 9092:9092 -c credential-bridge
cat > tenants.json <<'JSON'
[
  {
    "namespace": "tenant-1",
    "sa": "vault-sa",
    "token": "<该 namespace 的投影 SA JWT，可选>",
    "mapping": [
      {"key": "username", "path": "/v1/global/kv/data/tenant-1/secret/svc.admin.x", "rotation": "60s"},
      {"key": "mylxx",    "path": "/v1/global/kv/data/tenant-1/secret/abc123",      "rotation": "60s"}
    ]
  }
]
JSON
curl -X PUT http://127.0.0.1:9092/api/v1/tenants \
  -H "Authorization: Bearer $(cat admin-token)" --data-binary @tenants.json
curl -s http://127.0.0.1:9092/api/v1/values -H "Authorization: Bearer $(cat admin-token)"
```

`path` 是完整的 KV v2 路径，必须包含 `data/` 这一段；`rotation` 是 Go duration 字符串。值按
mapping 逐条读取，只留在内存里，按各自的 `rotation` 刷新；某条读失败就继续用上一个好值。mapping
条目还可以带 `"inject"` 启用 vault inject 链路：打开 `vaultInject.enabled: true` 后，当该字段的
Vault 值发生变化，Bridge 会用该条目推导出的 `hcv:<mount>/data/<logical>#<key>` 引用，对列出的每个
`{"provider": "...", "credential": "..."}` 目标调用 Gateway 的 `UpdateProvider`（workspace 就是该租户
的 namespace）。首次观察到值（包括 Bridge 重启后）会推一次，之后只在值变化时推，推送失败就在下一条
`rotation` 重试。Gateway 会重新保存该引用并重新解析（推送前 Bridge 会清掉该引用的缓存）；凭据所在
profile 需要设 `stable_placeholder: true`，这样运行中的沙箱里占位符保持不变。
租户集合会持久化在凭证 store 里（对象类型 `bridge.tenant-mapping`，SA token 用 KEK 加密），
启动时重新加载 —— `memory` 后端活不过重启。namespace 一旦出现在这里，该 workspace 就变成
*受约束的*：之后只能解析自己 mapping 推导出的租户前缀，即使全局白名单和 Vault policy 都允许，
Bridge 也会拒。`hcv:` 引用同时也改用**该租户自己的** Vault 身份去解析，也就是说授权它的是这条
租户的 policy，不再是 `vault.auth.role`；这个查找是每次调用时做的，所以接入不需要重启，删掉租户
就退回默认 role。`PUT` 是整体替换，所以重启会重新读 API 最后一次写入的内容。

一份带实际输出的本地测试记录在 [`docs/tenant-api-testing.md`](docs/tenant-api-testing.md)。

### Bridge-managed `private_key_jwt`

可选。打开 `privateKeyJWT.enabled: true` 后，Bridge 通过 Gateway API（`gateway.*` 的客户端
mTLS）发现 ProviderProfile，并为显式选中的凭据签发短时 OAuth access token。这条链路只传引用：
原始 access token 不会发给 Gateway，也不会写进凭据存储；签出的 token 只留在按 owner 绑定的
进程内存注册表里，发给 Gateway 的只有过期时间和 Provider 记录上一个随机、非密钥的
delivery-generation nonce。

只有同时满足两条的凭据才归 Bridge 管：

- profile 原生字段 `credentials[].refresh.strategy` 是 `external`（proto 里是 `EXTERNAL`），且
- profile 注解 `openshell.ai/credential-bridge/v1/credentials.<name>.kind` 等于
  `private_jwt_refresh`。

普通的静态或 `hcv:` 凭据、没标记的 `external` 条目，以及 Gateway 自己管理的刷新策略
（`oauth2_*`、`github_app_installation` 等）都不动。每个被管理的凭据是一份独立契约：自己的
client、私钥、IdP、断言和缓存。没有部署层的 profile 白名单；`providerPollInterval`（默认
`60s`）是全局的 Gateway `ListProviders` 发现间隔。

授权参数放 profile 原生字段，不要复制进注解：`name`（Bridge 身份与注解命名空间）、
`env_vars`（别名共享一次授权，`env_vars[0]` 是主注入 key）、`refresh.token_url`、
`refresh.scopes`、`refresh.refresh_before`。`refresh.max_lifetime` 不是 JWT 断言的 TTL。
Bridge 自己用的参数放在 `openshell.ai/credential-bridge/v1/credentials.<name>.` 前缀的
profile `annotations` 里：`kind`、`private_key_ref`、`access_token_ref`、`client_id`，以及可选的
`audience`（默认 `refresh.token_url`）、`assertion_ttl`（默认 `120s`）、`source`（`vault` 或
`files`）、`source_poll_interval`、`token_timeout`、`insecure_skip_verify`（布尔，默认
`false` —— 只对这一个凭据的 OAuth token HTTP 客户端跳过 TLS 校验，Gateway mTLS 和 Vault TLS
不变）。未知注解会被忽略；注解里绝不能放 PEM、token 或 bearer。完整示例见
[`examples/privatejwt-profile.yaml`](charts/openshell-credential-bridge/examples/privatejwt-profile.yaml)。

私钥走当前配置的 reader：`vault` 模式用该 workspace 被授权的 Vault 身份、经过
`vault.allowedPrefixes`（要覆盖私钥路径和稳定的 `access_token_ref` 绑定）；`files` 模式要求
给私钥输入配精确的 mapping，每次轮询重开文件。每次交换 Bridge 用 RS256 签一份新的 RFC 7523
断言，在凭据的 token endpoint 换取 token，装进内存注册表，然后用 CAS `UpdateProvider` 把过期
时间和 delivery-generation nonce 写到 Provider 上。没拿到 Gateway 回执的发布保持 pending，按
有上限的退避重试。内存未命中或重启后注册表同步刷新；没有绑定登记时，退回普通 `hcv:` 解析。

```yaml
vault:
  allowedPrefixes:
    - {mount: secret, prefix: keys/}
    - {mount: secret, prefix: tokens/}   # 稳定的输出绑定必须可读
gateway:
  target: https://openshell-gateway.example.com:443
  caFile: /run/secrets/gateway/ca.crt
  clientCertFile: /run/secrets/gateway/tls.crt
  clientKeyFile: /run/secrets/gateway/tls.key
  serverName: openshell-gateway
  timeout: 5s
privateKeyJWT:
  enabled: true
  gatewayCredentialDriver: credential-bridge
  gatewayCredentialRuntime: true
```

`gateway.*` 是到 Gateway 控制面的客户端 mTLS 连接，Bridge 不发 bearer token。Bridge 不检查
证书 OU —— 由 Gateway 决定这个身份能否调用 workspace API（开了 operator 认证时仍然要求
`OU=operator`）。Helm 里设 `gatewayClient.existingSecret` 和 `gateway.fsGroup`；两条链的 CA
不同时用 `gatewayClient.serverCA` 另配服务端信任。`storage.allowManaged` 是独立的：老的托管
凭据可以继续开，privatejwt 的 token 不会进托管存储。这条链路需要外部
`credential-bridge` UDS 驱动和 `gatewayCredentialRuntime: true`；OpenShell v0.1.11 没有能力
查询接口，所以这是部署前提，Bridge 无法自动检测。不需要 Vault 写白名单，也不改 Vault KV
历史。

### 排查 Vault 故障

把 `driver.logLevel: debug`（Helm）或 `server.logLevel: debug`（Bridge YAML）打开，或者单次运行
加 `--log-level debug`。改完配置要重启 Bridge。

`info` 级别下，日志会显示启动时的 CA 来源、可用性变化、RPC 摘要和失败原因；
`vault retry scheduled` 会带上失败的操作（`auth`、`renew`、`health`）、能拿到的 HTTP 状态码、
固定原因（`tls_unknown_authority`、`tls_hostname_mismatch`、`connection_refused`、`sealed`、
`ha_connection_unhealthy` 等）和重试间隔。debug 额外显示单条 HTTP 请求、成功的操作、重试冷却和
缓存统计。

任何级别都不会打印密钥值、JWT、Vault token、请求或响应体、header、密钥路径，也不会打印后端的
原始错误。CA 文件只在启动时读取，内容永不进日志。debug 健康请求里出现 HTTP 299 是 Vault SDK 的
诊断性状态覆盖，不代表健康。

## 配置参考

[`deploy/config.yaml`](deploy/config.yaml) 是 Bridge 配置的参考；在 Kubernetes 上它被挂载到
`/etc/openshell/credential-bridge.yaml`。**解析器拒绝未知字段。**

| 配置项 | 说明 |
| --- | --- |
| `reader.backend`、`reader.files` | `vault`（默认）或 `files`：从配置好的挂载根目录下，按「一个字段一个文件」精确映射。file 模式每次解析都重开文件、不使用缓存、原样返回字节 —— 结尾换行算内容。`reader.files.mountRoots` 是绝对路径的信任根目录列表；`reader.files.mappings` 是 `{mount, path, key, file}` 列表，每个字段对应某个根目录下的一个文件。 |
| `vault.address`、`vault.namespace` | Vault 的 HTTPS 地址和可选的企业 namespace；只在直连 Vault 模式下必填。API 路径前缀写进 URL（`https://vault:8200/lob`），客户端自己会加 `/v1`。 |
| `vault.allowedPrefixes` | 允许的 `{mount, prefix}` 组合。`""`/`"*"` = 该 mount 上全部路径；结尾 `/` = 一个目录；否则精确匹配一个逻辑路径。前缀不含 `data/` 段。空列表拒绝所有引用。 |
| `vault.auth`、`vault.tls` | Kubernetes auth 的 mount、role、投影 JWT 路径；可选 CA 文件，不填就用系统根证书。 |
| `vault.auth.roles` | 把 workspace 映射到它自己的 Vault role。不在表里的 workspace 用 `vault.auth.role`。 |
| `vault.writeAllowedPrefixes` | 为兼容保留的旧 Vault 写路径白名单；`private_key_jwt` 不再把 access token 写进 Vault，也不需要它。 |
| `vault.timeout`、`vault.retry` | Vault 单次请求超时（默认 `5s`）和共享的认证退避参数（`initialInterval` 1s、`maxInterval` 60s、`multiplier` 2、`jitter` 0.2）。 |
| `vault.failFast` | 默认 `false`：不依赖 Vault 就先提供 socket，后台重试认证。`true`：认证不过就不暴露 socket。 |
| `cache.ttl`、`cache.maxEntries` | Vault 读取结果的有上限内存缓存。`ttl: 0s` 关闭缓存；过期条目永不返回。 |
| `storage.backend` | `sqlite`（默认）、`postgres` 或 `memory`。切换后端**不会**迁移已有记录。 |
| `storage.sqlite.path`、`storage.postgres.dsnFile` | SQLite 的 PVC 文件；或从 Secret 挂载文件读出的 PostgreSQL DSN（非空、≤16 KiB、首尾无空白）。 |
| `storage.allowManaged` | 默认 `false`。设为 `true` 才会持久化 Gateway 的普通写入，包括沙箱 SSH host key 和 OAuth refresh 材料。与 `private_key_jwt` 无关，后者的 token 只留在内存里。 |
| `storage.encryption.kekFile`、`kekId` | 只读文件，正好 32 个原始字节（无换行、非 hex、非 base64），以及它稳定的 key ID。 |
| `server.socketPath`、`server.metricsAddress` | 私有 Unix socket 和可选的 HTTP `/metrics` 监听。示例把 metrics 绑在 `127.0.0.1:9091`，避开 Gateway 的端口。 |
| `server.adminAddress`、`server.adminTokenFile` | 可选的租户映射管理 API 及其 bearer token 文件。地址留空即关闭该 API。 |
| `server.logLevel` | `debug`、`info`（默认）、`warn`、`error`。 |
| `gateway.target`、`gateway.caFile`、`gateway.clientCertFile`、`gateway.clientKeyFile`、`gateway.serverName`、`gateway.timeout` | `private_key_jwt` 和 `vaultInject` 用的 Gateway 控制面客户端 mTLS 连接。`target` 必须是不带路径、查询、fragment 和凭据的 `https://` 地址；证书/私钥/CA 是绝对文件路径；`timeout` 取 100ms–30s（默认 `5s`）。Bridge 不发 bearer token，由 Gateway 决定这个客户端身份是否被授权。Helm 从 `gatewayClient.*` 渲染这些字段。 |
| `privateKeyJWT.enabled`、`privateKeyJWT.providerPollInterval`、`privateKeyJWT.gatewayCredentialDriver`、`privateKeyJWT.gatewayCredentialRuntime` | 启用 `private_key_jwt` 发现控制器。发现间隔默认 `60s`（1s–24h）。启用时 `gatewayCredentialDriver` 必须是 `credential-bridge`，且 `gatewayCredentialRuntime` 必须为 `true`。契约来自 ProviderProfile 注解，不来自部署配置。 |
| `vaultInject.enabled` | 通过 Gateway 控制面 API 把映射的 Vault 值变化推成 Gateway provider 凭据更新（必须配好 `gateway.*` 客户端 mTLS）。目标写在租户 mapping 条目可选的 `inject` 列表里；要求 `reader.backend: vault`。每个目标在接入或启动时先推一次，之后只在值变化时推；失败在下一条 mapping `rotation` 重试。 |

Vault role 只需要在指定 data 路径上的 KV v2 `read`，加上正常的 token 维护权限；不需要 list、
write、watch。业务凭证请一律以引用形式提交。开启托管写入后，Bridge 无法分辨一个普通字符串是否
最初来自 Vault，所以要保护好 Pod、限制 `exec`/debug 权限，并分别备份数据库和 KEK。
另见 [设计文档](docs/design.md) 和 [安全说明](SECURITY.md)。

## 三条凭证链路

Bridge 提供三条互不相干的链路，它们共用 Vault 客户端机制，但请求路径不同：

```
1. hcv: 引用   （沙箱凭证，拉取模型）
   openshell provider create --credential 'X=hcv:secret/data/...#k'
     -> Gateway 的 ResolveCredentials RPC
          -> 检查 vault.allowedPrefixes -> 用该 workspace 的 role 去解析
               -> 值返回给沙箱（只进内存缓存）

2. 租户映射    （运行时配置推送，API 模型 —— 以及可选的 vault inject）
   PUT /api/v1/tenants  （server.adminAddress）
     -> 每个租户自己的 Vault 客户端（用请求体里给的 role 和可选 token）
          -> 不查 allowedPrefixes -> 靠 Vault role 的 policy 做隔离
               -> 值留在内存里，按每条 mapping 的 rotation 刷新
                    -> mapping.inject 目标 + vaultInject.enabled：值变化时经客户端
                       mTLS 调 UpdateProvider(hcv: 引用)，让 Gateway 重新解析并下发新值

3. private_key_jwt  （Gateway 托管的外部 token 铸造，Bridge -> Gateway API）
   privateKeyJWT.enabled -> 经客户端 mTLS（gateway.*）调 ListProviders
     -> 凭据用 refresh.strategy=external + kind=private_jwt_refresh 显式选中
          -> 用 workspace 的 Vault 身份（或精确文件映射）读私钥
               -> 签 RS256 断言，去 IdP 换 token，token 留在内存
                    -> CAS UpdateProvider 写入过期时间和非密钥的 delivery generation
```

- `vault.allowedPrefixes` 管链路 1，以及链路 3 里走 Vault 的读取（私钥和稳定输出绑定）。它是
  粗粒度、进程级的预过滤，对租户映射的读取完全不生效 —— 后者的隔离完全来自每个租户 role 自己的
  Vault policy。
- 链路 1 回答「这个沙箱需要什么凭证」；链路 2 回答「把这些租户的值在 Bridge 内存里保持新鲜」；
  链路 3 为 Gateway 管理的 `external` 凭据铸造短时 access token，只发布过期时间和随机 generation
  nonce，不发布 token 本身。
- 删掉 `allowedPrefixes`（或设成 `*`）只会削弱链路 1 和 3；租户 API 照旧可用，反之亦然。
- 链路 3 不写 Vault 也不写托管存储：不需要 `vault.writeAllowedPrefixes`，也不改 Vault KV 历史。
- namespace 一旦出现在 `PUT /api/v1/tenants` 里，该 workspace 就变成*受约束的*：之后只能解析
  自己 mapping 推导出的租户前缀（每条已映射逻辑路径的第一段，例如
  `t-itamid-os-1/secret/svc.admin.x` -> `t-itamid-os-1/`）。前缀之外的引用会被 Bridge 拒掉，
  即使全局白名单和 Vault policy 都允许也一样。没有通过 API 接入的 workspace 保持原有行为，
  仍然只受全局白名单约束。Vault role 的 policy 是第二层、彼此独立的边界。
## 本地开发

需要 Go 1.26.11（或更高的 1.26 补丁版）、GNU Make，以及编译 CGO 版 SQLite 所需的 C 编译器。
跑 chart 检查还需要 Helm。

```sh
make build
bin/openshell-credential-bridge --version
make test
make test-integration
make chart-check
```

想在本机跑：复制一份 `deploy/config.yaml`，填上 Vault 设置、JWT 和 KEK 路径、以及可写的
SQLite 位置（或者 `storage.backend: memory` 干脆不要数据库）。socket 目录用一个私有目录：

```sh
socket_dir="$(mktemp -d)"
bin/openshell-credential-bridge --config ./bridge-local.yaml --init-storage
bin/openshell-credential-bridge --config ./bridge-local.yaml \
  --bind-socket "$socket_dir/credential-bridge.sock"
# 另开一个 shell，用同一个 socket 路径：
bin/openshell-credential-bridge --probe-socket "$socket_dir/credential-bridge.sock"
```

probe 只协商协议，不解析凭证也不访问 Vault。本地集成测试不等于真实的
Kubernetes/Gateway/Vault 验收。

其他参数：`--config`（默认 `/etc/openshell/credential-bridge.yaml`）、`--bind-socket`、
`--probe-socket`、`--init-storage`、`--log-level`、`--version`。

要重新生成 gRPC binding，安装 `protoc`、`protoc-gen-go`、`protoc-gen-go-grpc`，然后跑
`make generate`。仓库里 vendored 的协议和 Go binding 面向 v0.1.11，来源记录在
[`proto/UPSTREAM`](proto/UPSTREAM)。

## 裸 Kubernetes 部署

优先用 chart。如果确实要手写 Deployment，[`deploy/`](deploy/) 里有全部零件：`config.yaml`
（Bridge 配置）、`sidecar-patch.yaml`（合进现有 Gateway Deployment）、`gateway.toml`（合进
Gateway 配置）、`init-storage-job.yaml`（跑一次）。准备好租户 PVC 和 KEK Secret，在两个
manifest 里设置镜像，创建 ConfigMap，提供带 `ca.crt` 的 `vault-ca` 或删掉该挂载，并关掉
Gateway 自动扩缩容。

```sh
kubectl -n openshell create configmap credential-bridge-config \
  --from-file=credential-bridge.yaml=deploy/config.yaml
```

这个补丁会关闭自动 token 挂载，只替换 Gateway 的 Kubernetes API token 挂载；任何依赖自动挂载的
自定义容器都需要自己显式投影。

## 镜像与发布

镜像发布在 `docker.io/laiks/openshell-credential-bridge`，支持 `linux/amd64` 和 `linux/arm64`。
每次推 `main` 会发 `:main` 和不可变的 `:sha-<commit>`；版本 tag 发布不可变且带签名的版本。
请优先用 digest 或 `:sha-<commit>`，因为 `:main` 会移动。`VERSION` 是源码版本，不代表已经发布。
详见 [发布流程](docs/releasing.md) 和 [Changelog](CHANGELOG.md)。

## 故障排查

| 现象 | 原因 |
| --- | --- |
| `expected exactly one Gateway workload named …` | `gateway.workloadName` 不匹配，或者目标既不是 Deployment 也不是 StatefulSet |
| `plugin: {Name: … Type:postrenderer/v1} not found` | 用了 Helm 4。那条命令请用 Helm 3，或者自己用 `kubectl kustomize` 打补丁 |
| `"helm upgrade" requires 2 arguments` | values 文件写在了位置参数（chart）之后，或者写成了单独的 `--post-renderer-args -f` |
| `missing key "meta.helm.sh/release-name"` | Gateway 是 kubectl apply 的，没有 release；先给对象加注解 |
| Secret 确实是 32 字节，却报 `invalid credential encryption key` | Pod 的 `fsGroup` 不是 65532，root 所有、`0440` 的 Secret 卷 sidecar 读不了。`gateway.fsGroup` 保持不设 |
| `invalid configuration document` | 渲染出的 YAML 被手改过，或者某个值类型不对；驱动拒绝未知字段和被强制转换的标量 |
| `credential storage unavailable` | 三个原因，按出现顺序：镜像没开 CGO 编译；卷对 sidecar 不可写；失败的 `--init-storage` 留下了 0 字节的 `credentials.db` |
| 启动时报 `admin token file` | admin-token Secret 投影出的 key 名和 `server.adminTokenFile` 不一致 |
| Pod 卡在 `ContainerCreating`，事件说 ConfigMap 不存在 | `vault.tls.existingConfigMap` 指向的 ConfigMap 不在 Gateway 的 namespace 里 |
| Gateway 一直不读这个 socket | Gateway 自己的 `credential_drivers.credential-bridge` 还指向旧驱动 |
| `is not a built-in credential driver and has no [openshell.credential_drivers.…] table` | `credential_drivers` 写了驱动名，但缺 `transport = "uds"` / `socket_path` 那张表 |
| `[openshell.drivers.kubernetes]` 报 `unknown field` | 在 runtime key 旁边又设了旧的 `server.drivers.kubernetes.*` 写法 |
| `unencrypted Vault connections are restricted to loopback` | `vault.address` 用了 `http://` 指向非 loopback 主机。改用 HTTPS 加 CA，或者 port-forward 到 `127.0.0.1` |
| 镜像明明在两个节点上，sidecar 却 `Init:ImagePullBackOff` | kubelet 会回收没有 Pod 引用的镜像；重新导入，或者放进节点能访问的 registry |

## 参与贡献

见 [Contributing](CONTRIBUTING.md)、[Changelog](CHANGELOG.md) 和
[Code of Conduct](CODE_OF_CONDUCT.md)。本项目采用
[Apache-2.0](LICENSE) 许可；上游署名见 [NOTICE](NOTICE)。
