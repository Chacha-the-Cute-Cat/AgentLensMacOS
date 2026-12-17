# Development Guide

## 1. Development environments

### Ubuntu 22.04 (primary Core development)

Recommended packages:

```bash
sudo apt-get update
sudo apt-get install -y \
  build-essential cmake ninja-build clang clang-format clang-tidy \
  python3 pkg-config git
```

The Core library, policy engine, CLI demo, and all unit/integration tests must build and pass on Ubuntu with GCC 11 and Clang.

### macOS 15+ (platform compilation and host validation)

Required:

- macOS 15 or newer;
- Xcode / Command Line Tools with the macOS SDK;
- CMake 3.22+ and Ninja (or Xcode generator);
- Python 3 for the CLI integration test.

For a build focused on Core only:

```bash
cmake -S . -B build-core -G Ninja -DAGENTLENS_ENABLE_ESF=OFF
cmake --build build-core --parallel
ctest --test-dir build-core --output-on-failure
```

For the full macOS build:

```bash
cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DAGENTLENS_BUILD_TESTS=ON \
  -DAGENTLENS_ENABLE_ESF=ON \
  -DAGENTLENS_ENABLE_NETWORK_EXTENSION=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

## 2. Build options

| CMake option | Default | Notes |
| --- | --- | --- |
| `AGENTLENS_BUILD_TESTS` | `ON` | Unit tests + Python CLI integration test |
| `AGENTLENS_WARNINGS_AS_ERRORS` | `OFF` | Recommended `ON` on Linux CI; macOS CI keeps it off to tolerate SDK header warnings |
| `AGENTLENS_ENABLE_ESF` | `ON` on Apple, `OFF` elsewhere | Compiles `agentlens_platform_macos` and links Apple's public `libEndpointSecurity` and `libbsm` (`-lEndpointSecurity -lbsm`) |
| `AGENTLENS_ENABLE_NETWORK_EXTENSION` | `ON` on Apple, `OFF` elsewhere | Sets the build capability flag for the Swift scaffold; it does not create an installable `.systemextension` bundle |

`AGENTLENS_ENABLE_ESF` is ignored on non-Apple hosts; Ubuntu cannot compile the Objective-C++ adapter.

## 3. Strict local checks

```bash
cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=Debug \
  -DAGENTLENS_WARNINGS_AS_ERRORS=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

The Python integration test is registered automatically when Python 3 is found. It runs:

- `agentlensctl version`, `platform`, `check-rules`;
- `agentlensd --demo`;
- JSONL validation of event, gap, alert, lineage, and agent context records;
- `agentlensctl policy-test` replay of generated events;
- invalid-rule rejection;
- the non-macOS `--esf` error path.

## 4. Running the demo manually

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

`agentlensd --demo` writes a statistics line to stderr unless `--quiet` is used. When alerts go to stderr (`--alerts -` or `--alerts stderr`), summary output is suppressed or redirected so the JSONL alert stream stays clean.

## 5. macOS Endpoint Security compilation

On macOS the platform layer is built as `agentlens_platform_macos`:

```text
platform/macos/endpoint_security/ESClient.mm             # opaque ES client lifecycle + macOS 27 guards
platform/macos/endpoint_security/ESMessageConverter.mm   # es_message_t -> portable Event
platform/macos/endpoint_security/ProcessMonitor.mm       # NOTIFY process client
platform/macos/endpoint_security/FileMonitor.mm          # NOTIFY file client
platform/macos/endpoint_security/Authorization.mm        # AUTH client + immediate response
```

The public headers use plain C++ types (`std::uint32_t`, `void*` for opaque ES objects). EndpointSecurity headers are limited to `.mm` files.

### macOS 27 SDK guards

New APIs are compiled only when the SDK advertises macOS 27 and are called only under a runtime availability check:

```objc
#if defined(__MAC_OS_X_VERSION_MAX_ALLOWED) && __MAC_OS_X_VERSION_MAX_ALLOWED >= 270000
  if (__builtin_available(macOS 27.0, *)) {
    // es_set_deadline_miss_mode / es_new_descendants_client
  }
#endif
```

A macOS 15 SDK build therefore compiles the old code path without referencing missing symbols. A macOS 27 SDK build compiles both and safely falls back on older systems.

### Runtime prerequisites

A compiled build is not enough to receive ESF events. The executing binary must:

1. be signed with a provisioning profile containing `com.apple.developer.endpoint-security.client`;
2. run with the privileges expected by Apple's ESF deployment model (typically a System Extension or privileged daemon);
3. receive any required TCC/Full Disk Access approvals;
4. be properly packaged and installed, not run as an unsigned build artifact.

`agentlensd --esf` prints the ES client error (entitlement, privilege, permission, or client limit) returned by `es_new_client`.

## 6. Network Extension Swift type-check

The Swift files are intentionally not part of the CMake target because an installable Network Extension requires a separate Xcode app-extension/System Extension target with its own bundle ID, Info.plist, entitlements, and provisioning profile. CI still type-checks them:

```bash
SDK=$(xcrun --sdk macosx --show-sdk-path)
ARCH=$(uname -m)
TARGET="${ARCH}-apple-macos15.0"
xcrun --sdk macosx swiftc -typecheck -swift-version 5 -sdk "$SDK" -target "$TARGET" \
  platform/macos/network_extension/NetworkMonitor.swift \
  platform/macos/network_extension/FilterProvider.swift

plutil -lint platform/macos/network_extension/Info.plist
plutil -lint platform/macos/network_extension/AgentLensNetworkExtension.entitlements
plutil -lint platform/macos/common/AgentLensHost.entitlements
```

## 7. CI workflows

### `ci.yml` (Ubuntu 22.04)

- GCC and Clang matrix;
- CMake + Ninja;
- `AGENTLENS_WARNINGS_AS_ERRORS=ON` for GCC; warnings enforced where supported;
- build, unit tests, CLI integration test.

### `macos-build.yml` (macos-15)

- Xcode/version reporting;
- CMake + Ninja configure with ESF enabled;
- build of Core, CLIs, tests, and `agentlens_platform_macos`;
- CTest;
- `swiftc -typecheck` of Network Extension sources;
- `plutil -lint` of plist/entitlement templates;
- artifact upload of `agentlensd`, `agentlensctl`, and `agentlens_tests`.

GitHub-hosted runners do not provide production ESF/NE entitlements or an interactive macOS session for System Extension activation. Runtime validation must happen on a real Mac or dedicated self-hosted runner.

## 8. Adding a new event type

1. Add the enum value and normalized name in `core/include/agentlens/event/event.hpp` and `core/src/event/event.cpp`.
2. Add any payload fields to `Event` (prefer optional fields or `attributes` for event-specific values).
3. Update `event_to_json` and `event_from_json` in `core/src/event/event_json.cpp`.
4. Add policy field IDs and field resolution in `core/src/policy/policy_engine.cpp` if rules need to match the new fields.
5. Map the native ES event in `ESMessageConverter.mm` and add it to the corresponding monitor subscription/options.
6. Add unit tests for serialization, round-trip parsing, policy matching, and pipeline behavior.
7. Document the event in `docs/EVENT_SCHEMA.md` and the policy fields in `docs/POLICY_SCHEMA.md`.

Keep the Core free of Objective-C/Apple types. New macOS-specific fields should be represented as plain strings, integers, booleans, or optional structures.

## 9. Adding or editing policy rules

- Edit `config/rules.json`.
- Validate with `./build/agentlensctl check-rules config/rules.json`.
- Replay representative events with `./build/agentlensctl policy-test --event ...`.
- Keep deny rules disabled by default. Any enabled deny rule must be explicitly reviewed for failure mode, scope, and test coverage.

Rule loading is strict: unknown fields, duplicate keys, duplicate rule IDs, invalid operators, wrong literal types, and invalid event names are rejected.

## 10. Code style and design rules

- C++20; standard library only in Core.
- Prefer explicit, bounded data structures and deterministic JSON serialization.
- Never block an ES callback on queue capacity, file I/O, network I/O, or UI.
- Avoid copying full payloads; cap captured argv/path lengths in platform converters.
- Keep AUTH evaluation side-effect-free and allocation-light.
- Add tests for every bug fix and policy semantic change.
- `clang-format`/`clang-tidy` are recommended locally, but CI primarily enforces compiler warnings and tests.

## 11. Release checklist for a real macOS build

- [ ] Apple-approved ES entitlement and provisioning profile installed.
- [ ] System Extension bundle and host app signed with Developer ID.
- [ ] Notarization and stapling completed.
- [ ] Network Extension target (if included) has its own entitlement and Info.plist.
- [ ] Full Disk Access/PPPC and MDM pre-approval profile documented.
- [ ] macOS 15, 26, and 27 validation on supported architectures.
- [ ] Event-volume benchmark, queue-drop behavior, and gap detection verified.
- [ ] `AUTH` failure modes (`KILL`, `FAIL_CLOSED`, `FAIL_OPEN`) explicitly selected and tested in a pilot.
- [ ] Deny rules disabled unless approved for controlled enforcement.
