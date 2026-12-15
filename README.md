# OpenShell Credential Bridge

[![CI](https://github.com/AIAgentRuntime/openshell-credential-bridge/actions/workflows/ci.yml/badge.svg)](https://github.com/AIAgentRuntime/openshell-credential-bridge/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

**[English](README.en.md)** · **[中文](README.zh-CN.md)**

The OpenShell Credential Bridge is an external credential driver for
[OpenShell v0.1.11](https://github.com/ai-openshell/openshell/tree/v0.1.11). The Gateway loads
one driver, `credential-bridge`, over a Unix socket in its Pod. Vault values are fetched on
demand and kept only in a bounded in-memory cache — they never enter the Gateway database.

## Read this first

The install has four failure modes that are not visible from the chart's values, and each one
costs an afternoon: **Helm 4** cannot run the chart's post-renderer (use Helm 3), the **KEK**
must be exactly 32 *raw* bytes in a Secret (not hex, not base64, no trailing newline), the
patched Pod needs **`fsGroup: 65532`** or the sidecar cannot read that Secret, and the Gateway
must be told to reach the driver **by socket** — naming the driver is not enough. All four are
covered in
[Prerequisites](README.en.md#prerequisites) and
[Install on Kubernetes](README.en.md#install-on-kubernetes).

## Where to go

| I want to… | |
| --- | --- |
| Install it into a Gateway, from zero | [Install on Kubernetes](README.en.md#install-on-kubernetes) · [中文安装步骤](README.zh-CN.md#在-kubernetes-上安装) |
| Check whether I have everything | [Prerequisites](README.en.md#prerequisites) · [中文安装前提](README.zh-CN.md#安装前提) |
| Try it locally, no cluster | [Local development](README.en.md#local-development) · [中文本地开发](README.zh-CN.md#本地开发) |
| Use it: `hcv:` references, memory backend, tenant API | [Usage](README.en.md#usage) · [中文用法](README.zh-CN.md#用法) |
| Use Bridge-managed `private_key_jwt` | [Bridge-managed private_key_jwt](README.en.md#bridge-managed-private_key_jwt) · [中文](README.zh-CN.md#bridge-managed-private_key_jwt) |
| Understand the three credential flows | [The three credential flows](README.en.md#the-three-credential-flows) · [中文三条凭证链路](README.zh-CN.md#三条凭证链路) |
| Look up one setting | [Configuration reference](README.en.md#configuration-reference) · [中文配置参考](README.zh-CN.md#配置参考) |
| Recover from a broken install | [Troubleshooting](README.en.md#troubleshooting) · [中文故障排查](README.zh-CN.md#故障排查) |
| Read the chart's own values table | [Helm chart guide](charts/openshell-credential-bridge/README.md) |
| See a real install, verified on a live cluster | [Cluster procedure and verification](docs/gateway-install-verification.md) |
| Test the tenant management API locally | [Tenant API testing](docs/tenant-api-testing.md) |

## At a glance

```sh
chart=charts/openshell-credential-bridge

# 1. install the Bridge, and bootstrap an empty database once
helm upgrade --install bridge "$chart" -n openshell -f bridge-values.yaml \
  --set storage.initialize=true --wait --wait-for-jobs
helm upgrade bridge "$chart" -n openshell -f bridge-values.yaml \
  --set storage.initialize=false

# 2. install the Gateway through the post-renderer, so the release owns the sidecar
helm upgrade --install openshell oci://quay.io/ai-openshell/charts/openshell \
  --version 0.1.11 -n openshell \
  -f "$chart/examples/openshell-values.yaml" \
  --post-renderer "$chart/post-renderer/inject-sidecar.sh" \
  --post-renderer-args bridge --post-renderer-args "$chart" \
  --post-renderer-args=-f --post-renderer-args=bridge-values.yaml

# 3. verify
kubectl -n openshell get pod <gateway-pod>   # 2/2 Ready, both containers
```

Then submit credentials as references, never as values:

```sh
openshell provider create --name ado-user1 --type azure-devops \
  --credential 'ADO_ACCESS_TOKEN=hcv:secret/data/tenant-a/ado/user1#pat'
```

## Images

Published to `docker.io/laiks/openshell-credential-bridge` for `linux/amd64` and `linux/arm64`.
Prefer a digest or `:sha-<commit>` over `:main`, which moves. See
[Releasing](docs/releasing.md).

## Contribute

See [Contributing](CONTRIBUTING.md), [Changelog](CHANGELOG.md),
[Code of Conduct](CODE_OF_CONDUCT.md), and [Design](docs/design.md). Licensed under
[Apache-2.0](LICENSE); see [NOTICE](NOTICE) for upstream attribution.
