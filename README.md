# AgentLensMacOS

[![Ubuntu CI](https://github.com/Chacha-the-Cute-Cat/AgentLensMacOS/actions/workflows/ci.yml/badge.svg)](https://github.com/Chacha-the-Cute-Cat/AgentLensMacOS/actions/workflows/ci.yml)
[![macOS Build](https://github.com/Chacha-the-Cute-Cat/AgentLensMacOS/actions/workflows/macos-build.yml/badge.svg)](https://github.com/Chacha-the-Cute-Cat/AgentLensMacOS/actions/workflows/macos-build.yml)

**An independent open-source macOS host-security and AI agent runtime monitoring project**, built around a portable C++20 Core, Apple Endpoint Security, and an optional Network Extension metadata scaffold.

> Status: **v0.1.0 research prototype / observe-first**. The project builds and tests its Core on Ubuntu 22.04, builds the macOS Endpoint Security adapter on macOS CI, and includes a type-checked Network Extension source scaffold. It does **not** include Apple entitlements, signing identities, or an installable signed System Extension bundle.

中文简介见 [README.zh-CN.md](README.zh-CN.md)。

## What works in v0.1.0

- **Portable C++20 Core** with no Swift, Objective-C, or Apple framework dependency:
  - unified event model (`agentlens.event.v1`) with process identity, audit token, start time, code-signing metadata, lineage, agent context, file/network metadata, and telemetry gaps;
  - thread-safe process lineage table with bounded eviction and PID-reuse-safe keys;
  - agent session / tool-call tracker that resolves context for child and descendant processes;
  - JSON policy engine with single-event and ordered sequence rules;
  - side-effect-free in-memory authorization evaluation for AUTH callbacks;
  - bounded, non-blocking event queue and JSONL pipeline with file rotation and sequence-gap accounting;
  - deterministic JSON parser/serializer and ULID generator.
- **Command-line tools**:
  - `agentlensd` — demo runner and macOS ESF collector entry point;
  - `agentlensctl` — version/platform inspection, rule validation, and policy replay.
- **macOS Endpoint Security adapter** (`platform/macos/endpoint_security`):
  - separate NOTIFY process monitor, NOTIFY file monitor, and AUTH authorization monitor clients;
  - process events: exec, fork, exit, signal;
  - file events: open (opt-in), write, create, rename, unlink, truncate, mount;
  - stable process identity from audit token, start time, signature metadata, and lineage;
  - self-event suppression to prevent the daemon's own log writes from feeding back into the pipeline;
  - compile-time/runtime guards for macOS 27 APIs: deadline miss mode (`KILL` / `FAIL_CLOSED` / `FAIL_OPEN`) and descendants-only clients.
- **Network Extension scaffold** (`platform/macos/network_extension`):
  - Swift `NEFilterDataProvider` subclass;
  - metadata-only flow records with source audit tokens, URL host/port/scheme, and direction;
  - no payload capture/export;
  - type-checked by macOS CI.
- **Engineering**:
  - CMake 3.22+, C++20, GCC/Clang warnings, CTest;
  - 47 unit tests plus a Python end-to-end CLI integration test;
  - Ubuntu 22.04 (GCC + Clang) and macOS 15 GitHub Actions workflows, currently passing.

## Important platform boundary

| Capability | Ubuntu 22.04 | macOS SDK / Xcode | Signed macOS host |
| --- | --- | --- | --- |
| C++20 Core, policy, JSONL pipeline, CLI demo | Yes | Yes | Yes |
| Unit/integration tests | Yes | Yes | Yes |
| Compile Objective-C++ ESF adapter | No | Yes | Yes |
| Type-check Swift Network Extension sources | No | Yes | Yes |
| Create ESF client / receive ES events | No | No | Yes, with entitlement + privileges/FDA |
| Activate Network Extension | No | No | Yes, with entitlement + signed extension + approval/MDM |
| Production AUTH blocking | No | No | Yes, only after pilot and failure-mode design |

A green CI build proves source compatibility only. Apple must approve the Endpoint Security entitlement (`com.apple.developer.endpoint-security.client`) and the separate Network Extension entitlement. Full Disk Access/PPPC may also be required for protected data.

## Continuous verification

| Verification | Runner / toolchain | What is actually checked |
| --- | --- | --- |
| [Ubuntu CI](.github/workflows/ci.yml) | `ubuntu-22.04`, GCC 11 and Clang 14 | Release configure/build with `AGENTLENS_WARNINGS_AS_ERRORS=ON`; 47 unit tests; Python CLI integration test |
| [macOS Build](.github/workflows/macos-build.yml) | `macos-15` arm64, Xcode / Apple Clang | Core + Objective-C++ ESF adapter compile; link against `libEndpointSecurity` and `libbsm`; CTest; Swift Network Extension type-check; plist/entitlement lint; binary artifact upload |
| Local sanitizer run | Ubuntu 22.04, GCC 11 | ASan + UBSan build with the full CTest suite |

**Not proven by CI:** Apple entitlement approval, Full Disk Access/PPPC, System Extension installation/activation, live ESF event delivery, signed Network Extension packaging, AUTH blocking behavior on a real host, or resistance to a local administrator. Those require a real Mac with the appropriate signing, provisioning, and host configuration.

## Architecture

```text
            macOS host app / MDM / management plane (future)
                              │ install, pre-approve, policy, isolate
                              ▼
                       AgentLens host service
                 ┌────────────┴─────────────┐
                 │                          │
       ESF NOTIFY client(s)          ESF AUTH client
       process + file telemetry      small, memory-only rules
                 │                          │
                 │                   immediate allow/deny
                 │                   (no disk/network/UI work)
                 ▼
       bounded non-blocking queue
                 ▼
   ┌─────────────────────────────────────────────────────┐
   │ C++20 Core                                          │
   │  sequence gap tracking → process lineage            │
   │  → agent session/tool-call resolution               │
   │  → policy detection (single + sequence)             │
   │  → Event JSONL + Alert JSONL + health stats         │
   └─────────────────────────────────────────────────────┘
                 │
                 ▼
        local JSONL rotation (events.jsonl / alerts.jsonl)
        future: WAL, compression, mTLS upload, cloud detection

   Optional Network Extension (content filter / DNS metadata)
   └─ flow metadata + source audit token → future correlation path
```

The key rule is **separation of execution and analysis**:

- AUTH callbacks consult only compiled in-memory rules and respond immediately.
- NOTIFY events are normalized and enqueued without waiting for disk or network I/O.
- JSONL persistence, rule correlation, and future upload happen outside the ESF callback path.
- When the bounded queue is full, events are dropped and counted; gaps in the ES native sequence are emitted as `telemetry.gap` records.

More detail: [Architecture](docs/ARCHITECTURE.md) · [ESF Design](docs/ESF_DESIGN.md) · [Network Design](docs/NETWORK_DESIGN.md).

## Quick start on Ubuntu 22.04

Prerequisites:

```bash
sudo apt-get update
sudo apt-get install -y \
  build-essential cmake ninja-build clang clang-format clang-tidy \
  python3 pkg-config git
```

Configure, build, and test:

```bash
cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DAGENTLENS_WARNINGS_AS_ERRORS=ON

cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

Run the cross-platform demo scenario:

```bash
./build/agentlensd --demo \
  --rules config/rules.json \
  --events build/demo-events.jsonl \
  --alerts build/demo-alerts.jsonl
```

Inspect rules and replay the generated events through the policy engine:

```bash
./build/agentlensctl check-rules config/rules.json
./build/agentlensctl platform
./build/agentlensctl policy-test \
  --rules config/rules.json \
  --event build/demo-events.jsonl
```

The demo submits eight synthetic macOS-style events (including one deliberate source-sequence gap) through the real queue, lineage tracker, agent tracker, policy engine, and JSONL writers. It emits nine event records (eight events plus one `telemetry.gap`) and seven alerts covering agent shell execution, LaunchAgent persistence, unsigned temporary execution, agent-bounded execution, keychain access, and a sequence-correlated network connection.

## CLI reference

### `agentlensd`

| Option | Description |
| --- | --- |
| `--demo` | Run the built-in cross-platform scenario and exit |
| `--esf` | Start macOS ESF process + file NOTIFY collection (macOS build only) |
| `--esf-enforce` | Add an AUTH_EXEC client using in-memory policy rules |
| `--rules FILE` | Load a rules JSON file; otherwise use the embedded `config/rules.json` |
| `--events FILE` | Event JSONL destination; `-` means stdout (default: `events.jsonl`) |
| `--alerts FILE` | Alert JSONL destination; `-` means stderr (default: `alerts.jsonl`) |
| `--max-queue N` | Bounded queue capacity (default: `8192`) |
| `--batch-size N` | Consumer batch size (default: `64`) |
| `--rotate-bytes N` | File rotation threshold (default: 64 MiB) |
| `--keep-files N` | Rotated backups retained per stream (default: `10`) |
| `--quiet` | Suppress the final statistics summary |
| `--verbose` | Print monitor lifecycle messages to stderr |
| `--version` / `--help` | Print build capabilities or full usage |

When both streams point to the same file path, `agentlensd` shares one rotation-aware sink so mixed event/alert JSONL remains valid. Passing `--events - --alerts -` sends events to stdout and alerts to stderr.

### `agentlensctl`

```text
agentlensctl version
agentlensctl platform
agentlensctl check-rules [FILE]
agentlensctl policy-test [--rules FILE] --event FILE
```

- `check-rules` validates the embedded rule set or a supplied JSON file.
- `policy-test` accepts either a single JSON object (including pretty-printed input) or JSONL, replays it through the lineage and policy engines, and prints one authorization/alert summary per event.
- `platform` prints host identity, build capabilities, and supported schemas as JSON.

## Clone and build on macOS

Quick copy-paste if Xcode/Command Line Tools, CMake, Ninja, Git, and Python 3 are already installed:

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

The complete step-by-step flow is below.

### 1. Install prerequisites on macOS

Requirements:

- macOS 15 or newer (macOS 15 arm64 is verified by CI);
- Xcode or Xcode Command Line Tools (Apple Clang + macOS SDK);
- Git, CMake 3.22+, Ninja, and Python 3 (for the CLI integration test).

Install Xcode Command Line Tools:

```bash
xcode-select --install
```

Full Xcode is recommended for Xcode projects and `xcodebuild`. If multiple Xcode installations exist, select the intended one:

```bash
sudo xcode-select -s /Applications/Xcode.app/Contents/Developer
sudo xcodebuild -license accept
```

Install CMake, Ninja, and Python with Homebrew. If Homebrew is not installed:

```bash
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
```

Configure Homebrew in the current shell and install the build tools:

```bash
# Apple Silicon Mac
eval "$(/opt/homebrew/bin/brew shellenv)"
# Intel Mac uses:
# eval "$(/usr/local/bin/brew shellenv)"

brew install cmake ninja python
```

Verify the toolchain and SDK:

```bash
xcrun --sdk macosx --show-sdk-path
clang++ --version
cmake --version
ninja --version
python3 --version
git --version
```

### 2. Clone the repository on macOS

```bash
git clone https://github.com/Chacha-the-Cute-Cat/AgentLensMacOS.git
cd AgentLensMacOS
```

### 3. Configure, compile, and test

Full macOS build including the Objective-C++ Endpoint Security adapter:

```bash
cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DAGENTLENS_BUILD_TESTS=ON \
  -DAGENTLENS_ENABLE_ESF=ON \
  -DAGENTLENS_ENABLE_NETWORK_EXTENSION=ON

cmake --build build --parallel "$(sysctl -n hw.ncpu)"
ctest --test-dir build --output-on-failure
```

`AGENTLENS_ENABLE_ESF=ON` compiles `platform/macos/endpoint_security` and links `agentlensd` with Apple's public `libEndpointSecurity` and `libbsm` stubs (`-lEndpointSecurity -lbsm`). CMake defaults `CMAKE_OSX_DEPLOYMENT_TARGET` to `15.0`. It builds the host architecture by default; add `-DCMAKE_OSX_ARCHITECTURES=arm64` or `-DCMAKE_OSX_ARCHITECTURES=x86_64` to override.

Expected local binaries after a successful build:

- `build/agentlensd`
- `build/agentlensctl`
- `build/tests/agentlens_tests`

For a Core-only build without the ESF adapter:

```bash
cmake -S . -B build-core -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DAGENTLENS_BUILD_TESTS=ON \
  -DAGENTLENS_ENABLE_ESF=OFF
cmake --build build-core --parallel "$(sysctl -n hw.ncpu)"
ctest --test-dir build-core --output-on-failure
```

### 4. Run the demo and policy replay locally

The demo and policy tools do **not** require an Apple ESF entitlement:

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

This exercises the C++20 Core, bounded queue, process lineage, agent context correlation, policy engine, sequence-gap detection, JSONL rotation, and CLI tools on the Mac.

### 5. Optional: type-check the Network Extension Swift scaffold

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

This only type-checks the source scaffold; it does not produce a signed `.systemextension` bundle.

### 6. ESF runtime usage (requires signing and entitlement)

A locally compiled command-line binary is **not** a deployable ESF product. On a real Mac, the ESF clients must be placed in a properly signed and provisioned System Extension or privileged daemon with the Apple-approved entitlement (`com.apple.developer.endpoint-security.client`) and appropriate TCC/Full Disk Access. Without the entitlement or required authorization, `es_new_client` fails (for example with `ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED` or `ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED`).

After packaging and signing, the intended entry points are:

```bash
# Observe-only: ESF process + file NOTIFY clients
sudo ./build/agentlensd --esf \
  --rules config/rules.json \
  --events /var/log/agentlens/events.jsonl \
  --alerts /var/log/agentlens/alerts.jsonl

# Research enforcement: adds AUTH_EXEC with compiled in-memory deny/allow rules
sudo ./build/agentlensd --esf --esf-enforce \
  --rules config/rules.json \
  --events /var/log/agentlens/events.jsonl \
  --alerts /var/log/agentlens/alerts.jsonl
```

The default rules file contains no enabled deny rules, so `--esf-enforce` is allow-only until an operator explicitly enables an AUTH rule in an isolated test environment. See [ESF Design](docs/ESF_DESIGN.md) before enabling blocking.

## Supported macOS matrix

- Primary target for v0.1: **macOS 15 (Sequoia), 26 (Tahoe), and 27 (Golden Gate)**.
- The hosted workflow in this repository currently verifies **macOS 15 arm64**. macOS 26/27 source paths are guarded for their respective SDKs/runtimes and should be validated on those systems; this is not yet covered by the hosted runner.
- `arm64` is the primary architecture. The code has no arm64-only Core assumptions; macOS 15/26 builds may also be produced for `x86_64`.
- macOS 27 symbols are compiled only with a macOS 27 SDK and executed only at runtime on macOS 27+ via availability checks. A macOS 15 SDK build remains valid.
- Every host record includes OS name, product version, build (`kern.osversion`), kernel version, architecture, hostname, and boot session UUID rather than relying on a marketing version alone.

## Build options

| Option | Default | Description |
| --- | --- | --- |
| `AGENTLENS_BUILD_TESTS` | `ON` | Build unit tests and register CTest integration tests |
| `AGENTLENS_WARNINGS_AS_ERRORS` | `OFF` | Add `-Werror` (or `/WX`) to project targets |
| `AGENTLENS_ENABLE_ESF` | `ON` on Apple, otherwise `OFF` | Compile the macOS Endpoint Security adapter |
| `AGENTLENS_ENABLE_NETWORK_EXTENSION` | `ON` on Apple, otherwise `OFF` | Mark the Network Extension source scaffold as present in build capabilities; Swift files are type-checked by CI |

## Repository layout

```text
AgentLensMacOS/
├── CMakeLists.txt
├── config/rules.json                 # default macOS policy rules
├── core/
│   ├── include/agentlens/
│   │   ├── event/                    # Event, Alert, JSON codec, gap tracker
│   │   ├── process/                  # lineage + ProcessMonitor abstraction
│   │   ├── agent/                    # session/tool-call correlation
│   │   ├── policy/                   # rule + authorization engine
│   │   ├── pipeline/                 # bounded queue, JSONL sinks, rotation
│   │   ├── platform/                 # host/capability inspection
│   │   └── util/                     # JSON, time, ULID, strings
│   └── src/
├── platform/macos/
│   ├── endpoint_security/            # Objective-C++ ESF clients and converters
│   ├── network_extension/            # Swift NEFilterDataProvider scaffold + plist
│   └── common/                       # entitlement templates
├── cli/                              # agentlensd + agentlensctl
├── tests/                            # unit tests + Python CLI integration test
├── docs/                             # architecture, schemas, platform design
└── .github/workflows/                # Ubuntu CI + macOS build
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Development Guide](docs/DEVELOPMENT.md)
- [Event & Alert Schema](docs/EVENT_SCHEMA.md)
- [Policy Rule Schema](docs/POLICY_SCHEMA.md)
- [Endpoint Security Design](docs/ESF_DESIGN.md)
- [Network Extension Design](docs/NETWORK_DESIGN.md)
- [Security Policy](SECURITY.md)

## Development roadmap

1. **v0.1 — Foundation (this release)**: portable Core, event/policy/JSONL pipeline, CLI demo, ESF adapters compiled in CI, Network Extension scaffold.
2. **v0.2 — Real-host validation**: package an entitled ESF System Extension, validate notifications on macOS 15/26/27, benchmark event volume and queue loss, finish self-protection and health reporting.
3. **v0.3 — Network visibility**: package a signed Network Extension, forward metadata through XPC, correlate flows with ESF process identity.
4. **v0.4 — Local durability and management**: WAL/spool, compressed upload, mTLS/device identity, MDM profile templates, remote policy versioning.
5. **v0.5 — Controlled enforcement**: narrow AUTH_EXEC/file rules, explicit fail-open/fail-closed policy, staged rollout and emergency bypass.

## License

Apache License 2.0. See [LICENSE](LICENSE).
