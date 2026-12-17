# AgentLensMacOS

[![Ubuntu CI](https://github.com/Chacha-the-Cute-Cat/AgentLensMacOS/actions/workflows/ci.yml/badge.svg)](https://github.com/Chacha-the-Cute-Cat/AgentLensMacOS/actions/workflows/ci.yml)
[![macOS Build](https://github.com/Chacha-the-Cute-Cat/AgentLensMacOS/actions/workflows/macos-build.yml/badge.svg)](https://github.com/Chacha-the-Cute-Cat/AgentLensMacOS/actions/workflows/macos-build.yml)

**AgentLensMacOS** 是一个独立开源的 macOS 主机安全与 AI Agent 运行时监控研究原型。项目采用“跨平台 C++20 Core + macOS 原生适配层”的结构：

- Ubuntu 22.04 可以完成绝大部分 Core 开发、单元测试、策略测试和 JSONL 管道验证；
- GitHub Actions 的 `macos-15` arm64 Runner 使用 Xcode/Apple SDK 编译并链接 Endpoint Security Objective-C++ 适配层，执行全部 CTest，并对 Network Extension Swift 骨架做类型检查；
- 真正的 Endpoint Security entitlement、System Extension 签名安装、TCC/Full Disk Access、Network Extension 激活和阻断测试，必须在具备授权与签名条件的真实 macOS 环境中完成。

**仓库地址：** [github.com/Chacha-the-Cute-Cat/AgentLensMacOS](https://github.com/Chacha-the-Cute-Cat/AgentLensMacOS) · **English README:** [README.md](README.md)

> 当前版本：**v0.1.0 研究原型，默认 observe-first（观察优先）**。Core/CLI 已在 Ubuntu 22.04（GCC 11、Clang 14）验证；ESF 适配层已在 macOS 15 arm64 CI 上完成编译、链接和测试；Swift Network Extension 骨架已通过 macOS 15 SDK 类型检查。仓库不包含 Apple entitlement、开发者签名证书或可直接分发的 System Extension 安装包。

## 当前已实现能力

### 跨平台 C++20 Core

- 统一事件模型 `agentlens.event.v1`：
  - 进程身份：`pid`、`ppid`、`uid/gid`、`start_time_ns`、`audit_token`、签名身份、CDHash、platform binary；
  - 进程血缘 `process.lineage`；
  - AI Agent 上下文：`session_id`、`correlation_id`、`conversation_id`、`tool_call_id`、`framework`、`tool_name`；
  - 文件、网络、结果、来源、授权裁决与 `telemetry.gap` 字段。
- `ProcessLineage`：线程安全、有界淘汰、可处理 PID 复用与 `fork/exec/exit` 关系。
- `AgentSessionTracker`：支持会话和工具调用绑定，沿进程血缘为子进程/后代进程继承最近的 Agent 工具上下文。
- `PolicyEngine`：
  - JSON 规则格式 `agentlens.rules.v1`；
  - 单事件匹配和同进程树时间窗序列匹配；
  - 内存态 `allow` / `deny` 授权裁决，`deny` 永远优先；
  - AUTH 回调使用的授权评估完全无 I/O 副作用。
- `EventPipeline`：
  - 有界非阻塞队列，满队列计数丢弃，不阻塞 ESF 回调；
  - 原生 `seq_num` 缺口检测并生成 `telemetry.gap`；
  - 自动注入进程血缘与 Agent 上下文；
  - 输出 `agentlens.event.v1` 与 `agentlens.alert.v1` JSONL；
  - 文件轮转与 `0600` 权限。
- 命令行工具：
  - `agentlensd`：跨平台演示模式 + macOS ESF 采集入口；
  - `agentlensctl`：版本/平台能力查询、规则校验、事件策略回放。

### macOS Endpoint Security 适配层

位于 `platform/macos/endpoint_security/`：

- `ESProcessMonitor`：NOTIFY_EXEC / FORK / EXIT / SIGNAL；
- `ESFileMonitor`：NOTIFY_OPEN（默认关闭以控制事件量）/ WRITE / CREATE / RENAME / UNLINK / TRUNCATE / MOUNT；
- `ESAuthorizationMonitor`：AUTH_EXEC（默认）、可选 AUTH_OPEN / AUTH_RENAME / AUTH_UNLINK；
- `AUTH` 与 `NOTIFY` 使用独立 ES 客户端；
- 对自身进程产生的文件写入和授权事件做防回环处理；
- 编译期和运行期双重判断 macOS 27 新能力：
  - `es_set_deadline_miss_mode`：`KILL` / `FAIL_CLOSED` / `FAIL_OPEN`；
  - `es_new_descendants_client`：仅观察调用进程及其后代。

### Network Extension Swift 骨架

位于 `platform/macos/network_extension/`：

- `NEFilterDataProvider` 子类 `AgentLensFilterProvider`；
- `NetworkMonitor` 提取 `sourceAppAuditToken`、`sourceProcessAuditToken`、flow UUID、URL host/port/scheme 和方向；
- 仅记录元数据，不读取或上传网络载荷；
- macOS CI 使用 `swiftc -typecheck` 校验语法和 SDK 类型。

### CI 验证范围

| 验证项 | 运行环境 | 实际验证内容 |
| --- | --- | --- |
| [Ubuntu CI](.github/workflows/ci.yml) | `ubuntu-22.04`，GCC 11 + Clang 14 | Release 构建（`AGENTLENS_WARNINGS_AS_ERRORS=ON`）、47 个单元测试、Python CLI 集成测试 |
| [macOS Build](.github/workflows/macos-build.yml) | `macos-15` arm64，Xcode / Apple Clang | C++20 Core 与 Objective-C++ ESF 适配层编译；链接 `libEndpointSecurity` 和 `libbsm`；CTest；Swift Network Extension 类型检查；plist/entitlement 校验；二进制产物上传 |
| 本地 Sanitizer | Ubuntu 22.04，GCC 11 | ASan + UBSan 全量构建与测试 |

**CI 不能证明：** Apple entitlement 审批、Full Disk Access/PPPC 授权、System Extension 安装与激活、真实 ESF 事件采集、已签名 Network Extension 运行、真实主机 AUTH 阻断效果，以及对本地管理员的绝对防护。这些必须在具备签名与授权条件的真实 Mac 上验证。

## Ubuntu 22.04 快速开始

```bash
sudo apt-get update
sudo apt-get install -y \
  build-essential cmake ninja-build clang clang-format clang-tidy \
  python3 pkg-config git

cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DAGENTLENS_WARNINGS_AS_ERRORS=ON

cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

运行演示场景：

```bash
./build/agentlensd --demo \
  --rules config/rules.json \
  --events build/demo-events.jsonl \
  --alerts build/demo-alerts.jsonl
```

查看规则校验和策略回放：

```bash
./build/agentlensctl check-rules config/rules.json
./build/agentlensctl platform
./build/agentlensctl policy-test \
  --rules config/rules.json \
  --event build/demo-events.jsonl
```

演示会提交 8 个合成事件（其中故意制造 1 个原生序号缺口），经过真实的队列、血缘、Agent 上下文、策略引擎和 JSONL 写入器，最终输出 9 条事件（含 1 条 `telemetry.gap`）和 7 条告警。

## 命令行速查

### `agentlensd`

| 参数 | 说明 |
| --- | --- |
| `--demo` | 运行内置跨平台演示场景后退出 |
| `--esf` | 启动 macOS ESF 进程与文件 NOTIFY 采集（仅 macOS 构建） |
| `--esf-enforce` | 额外启用 AUTH_EXEC 内存态策略裁决 |
| `--rules FILE` | 指定规则 JSON；未指定时使用内嵌 `config/rules.json` |
| `--events FILE` | 事件 JSONL 输出路径；`-` 表示 stdout（默认 `events.jsonl`） |
| `--alerts FILE` | 告警 JSONL 输出路径；`-` 表示 stderr（默认 `alerts.jsonl`） |
| `--max-queue N` | 有界队列容量（默认 `8192`） |
| `--batch-size N` | 消费批次大小（默认 `64`） |
| `--rotate-bytes N` | 单文件轮转阈值（默认 64 MiB） |
| `--keep-files N` | 每个流保留的轮转备份数量（默认 `10`） |
| `--quiet` | 不输出最终统计信息 |
| `--verbose` | 向 stderr 输出监控器生命周期信息 |
| `--version` / `--help` | 查看构建能力或完整帮助 |

当 events 与 alerts 指向同一文件时，`agentlensd` 会共享同一个轮转写入器，避免并发轮转破坏 JSONL。使用 `--events - --alerts -` 时，事件走 stdout，告警走 stderr。

### `agentlensctl`

```text
agentlensctl version
agentlensctl platform
agentlensctl check-rules [FILE]
agentlensctl policy-test [--rules FILE] --event FILE
```

- `check-rules`：校验内嵌规则或指定 JSON 文件；
- `policy-test`：支持单个 JSON 对象（含格式化 JSON）或 JSONL，回放进程血缘和策略引擎，并为每个事件输出授权裁决与告警摘要；
- `platform`：以 JSON 输出主机信息、构建能力及支持的 Schema。

## 在 macOS 上克隆并编译

如果已经安装 Xcode/命令行工具、CMake、Ninja、Git 和 Python 3，可以直接复制执行：

```bash
git clone https://github.com/Chacha-the-Cute-Cat/AgentLensMacOS.git
cd AgentLensMacOS

cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DAGENTLENS_BUILD_TESTS=ON \
  -DAGENTLENS_ENABLE_ESF=ON \
  -DAGENTLENS_ENABLE_NETWORK_EXTENSION=ON

cmake --build build --parallel "$(sysctl -n hw.ncpu)"
ctest --test-dir build --output-on-failure
```

下面是完整的从零安装、克隆、编译与验证步骤。

### 1. 安装 macOS 基础工具

环境要求：

- macOS 15 或更新版本（当前 CI 已验证 macOS 15 arm64）；
- Xcode 或 Xcode Command Line Tools（提供 Apple Clang 与 macOS SDK）；
- Git、CMake 3.22+、Ninja，以及 Python 3（用于 CLI 集成测试）。

安装 Xcode Command Line Tools：

```bash
xcode-select --install
```

如需使用 Xcode 工程或 `xcodebuild`，建议安装完整 Xcode。存在多个 Xcode 时，切换到目标版本：

```bash
sudo xcode-select -s /Applications/Xcode.app/Contents/Developer
sudo xcodebuild -license accept
```

使用 Homebrew 安装 CMake、Ninja 和 Python。如果尚未安装 Homebrew：

```bash
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
```

在当前终端加载 Homebrew 环境并安装工具：

```bash
# Apple Silicon Mac
eval "$(/opt/homebrew/bin/brew shellenv)"
# Intel Mac 使用：
# eval "$(/usr/local/bin/brew shellenv)"

brew install cmake ninja python
```

检查工具链与 macOS SDK：

```bash
xcrun --sdk macosx --show-sdk-path
clang++ --version
cmake --version
ninja --version
python3 --version
git --version
```

### 2. 克隆 AgentLensMacOS

```bash
git clone https://github.com/Chacha-the-Cute-Cat/AgentLensMacOS.git
cd AgentLensMacOS
```

### 3. 配置、编译并运行测试

完整构建（包含 Objective-C++ Endpoint Security 适配层）：

```bash
cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DAGENTLENS_BUILD_TESTS=ON \
  -DAGENTLENS_ENABLE_ESF=ON \
  -DAGENTLENS_ENABLE_NETWORK_EXTENSION=ON

cmake --build build --parallel "$(sysctl -n hw.ncpu)"
ctest --test-dir build --output-on-failure
```

`AGENTLENS_ENABLE_ESF=ON` 会编译 `platform/macos/endpoint_security` 下的 Objective-C++ 适配层，并通过 `-lEndpointSecurity -lbsm` 链接 Apple 的公开 Endpoint Security 与 BSM 桩库。CMake 默认将 `CMAKE_OSX_DEPLOYMENT_TARGET` 设为 `15.0`，并默认编译当前主机架构；如需指定架构，可加 `-DCMAKE_OSX_ARCHITECTURES=arm64` 或 `-DCMAKE_OSX_ARCHITECTURES=x86_64`。

编译成功后可得到：

- `build/agentlensd`
- `build/agentlensctl`
- `build/tests/agentlens_tests`

如果只需要编译跨平台 Core（不编译 ESF 适配层）：

```bash
cmake -S . -B build-core -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DAGENTLENS_BUILD_TESTS=ON \
  -DAGENTLENS_ENABLE_ESF=OFF
cmake --build build-core --parallel "$(sysctl -n hw.ncpu)"
ctest --test-dir build-core --output-on-failure
```

### 4. 本地运行演示与策略回放

演示和策略工具**不需要** Apple ESF entitlement，可直接在 macOS 上验证 Core 功能：

```bash
./build/agentlensd --demo \
  --rules config/rules.json \
  --events build/demo-events.jsonl \
  --alerts build/demo-alerts.jsonl

./build/agentlensctl check-rules config/rules.json
./build/agentlensctl policy-test \
  --rules config/rules.json \
  --event build/demo-events.jsonl
```

该流程会在 Mac 上验证 C++20 Core、有界队列、进程血缘、Agent 上下文关联、策略引擎、序号缺口检测、JSONL 轮转及命令行工具。

### 5. 可选：检查 Network Extension Swift 骨架

```bash
SDK="$(xcrun --sdk macosx --show-sdk-path)"
ARCH="$(uname -m)"
xcrun --sdk macosx swiftc -typecheck -swift-version 5 \
  -sdk "$SDK" \
  -target "${ARCH}-apple-macos15.0" \
  platform/macos/network_extension/NetworkMonitor.swift \
  platform/macos/network_extension/FilterProvider.swift

plutil -lint platform/macos/network_extension/Info.plist
plutil -lint platform/macos/network_extension/AgentLensNetworkExtension.entitlements
plutil -lint platform/macos/common/AgentLensHost.entitlements
```

该步骤只做源码类型检查，不会生成已签名的 `.systemextension` 安装包。

### 6. ESF 运行入口（需要签名与 entitlement）

本地编译出的普通命令行程序**不是**可直接部署的 ESF 产品。在真实 Mac 上，ESF 客户端必须放入正确签名并具备 provisioning 的 System Extension 或特权守护进程，同时具备 Apple 批准的 `com.apple.developer.endpoint-security.client` entitlement 及必要的 TCC/Full Disk Access。缺少 entitlement 或授权时，`es_new_client` 会失败（例如 `ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED` 或 `ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED`）。

完成签名和打包后，预期入口如下。

仅观察模式：

```bash
sudo ./build/agentlensd --esf \
  --rules config/rules.json \
  --events /var/log/agentlens/events.jsonl \
  --alerts /var/log/agentlens/alerts.jsonl
```

测试认证阻断路径（仅限隔离研究环境）：

```bash
sudo ./build/agentlensd --esf --esf-enforce \
  --rules config/rules.json \
  --events /var/log/agentlens/events.jsonl \
  --alerts /var/log/agentlens/alerts.jsonl
```

默认规则文件中没有启用任何 `deny` 规则，因此即使使用 `--esf-enforce`，默认也是全部放行。真正上线前必须完成 Apple entitlement、System Extension 签名、Developer ID 公证、Full Disk Access/PPPC、MDM 预批准以及失败开放/关闭策略设计。

## 版本支持与边界

- 首版目标：**macOS 15、26、27**；
- 当前仓库托管 CI 实际验证的是 **macOS 15 arm64**；macOS 26/27 对应代码路径已按 SDK/运行期保护，但仍需在对应系统上进一步验证；
- 主要架构：`arm64`；Core 不含架构绑定，macOS 15/26 可按需构建 `x86_64`；
- macOS 27 新 API 使用 SDK 宏和 `__builtin_available` 双重保护，macOS 15 SDK 仍可正常编译；
- 不采用 kext、eBPF 移植、进程注入或私有 hook；
- 不做通用内存查杀，不承诺不可卸载的“绝对自保护”；
- Network Extension 内容过滤沙箱不允许导出任意网络载荷，首版不默认启用 TLS 解密；
- GitHub Actions 编译成功不等于具备 ESF/NE 运行权限，也不等于完成真实主机安全测试。

## 文档

- [架构设计](docs/ARCHITECTURE.md)
- [开发指南](docs/DEVELOPMENT.md)
- [事件与告警 Schema](docs/EVENT_SCHEMA.md)
- [策略规则 Schema](docs/POLICY_SCHEMA.md)
- [Endpoint Security 设计](docs/ESF_DESIGN.md)
- [Network Extension 设计](docs/NETWORK_DESIGN.md)
- [安全策略](SECURITY.md)

## 许可证

Apache License 2.0，见 [LICENSE](LICENSE)。
