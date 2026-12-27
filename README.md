# coakka-runtime-tauri

![CoAkka](https://raw.githubusercontent.com/phuong-tran/coakka-samples/a539dfcd7dc8d93c5b1c61b1324899af13d47ca6/docs/common/assets/brand/coakka-logo.png)

**Your work. Your language. Connected.**

CoAkka Tauri Intents (`coakka-tauri-intents`) lets a Tauri 2 WebView
ask a named service for a JSON reply. Your Rust command authorizes the
caller. CoAkka Runtime routes the request and matches the reply.

[CoAkka Portal](https://coakka.io) · [Benchmarks](https://github.com/phuong-tran/coakka-publish/blob/main/coakka-runtime/benchmark/README.md) · [Replay guide](https://github.com/phuong-tran/coakka-publish/blob/main/docs/pi5-benchmark-quickstart.md)

[CoAkka HTTP Runtime](https://github.com/phuong-tran/coakka-publish/tree/main/coakka-http-runtime) serves HTTP APIs and web content.
[CoAkka Logger](https://github.com/phuong-tran/coakka-samples/blob/main/docs/coakka-logger/README.md) provides bounded application logging.

## Contents

- [Overview](#overview)
- [Install and quickstart](#install-and-quickstart)
- [Compatibility and versions](#compatibility-and-versions)
- [Upgrade or migrate](#upgrade-or-migrate)
- [Features and guides](#features-and-guides)
  - [WebView commands](#webview-commands)
  - [Connection strategy](#connection-strategy)
  - [TCP and credentials](#tcp-and-credentials)
  - [Monitoring](#monitoring)
  - [Causal errors](#causal-errors)
  - [File and Stream Lane](#file-and-stream-lane)
  - [Shutdown](#shutdown)
- [Deployment](#deployment)
- [Samples, benchmarks and support](#samples-benchmarks-and-support)
- [Sponsorship](#sponsorship)
- [License](#license)

## Overview

A desktop order form can send an intent to a Rust command, which asks a
pricing service for a quote and returns the result to the form. An HTTP
service can expose the same business operation to a browser. CoAkka Logger
can record its outcome. Each product works independently.

- The WebView sends a typed intent and receives an owned result or error.
  The Rust application controls which windows may invoke each operation.
- `RuntimeIntentDispatcher` connects JSON handlers to [named targets](https://github.com/phuong-tran/coakka-samples/blob/main/docs/coakka-runtime/explanation/runtime-message-and-routing-model.md).
  The paired Rust connector supports events and transfers in trusted host code.
- Your application supplies Tauri, the WebView, permissions and the executor.

## Install and quickstart

Version **3.4.1** contains two source packages. Keep `tauri-intents/` and
`rust/` together. Both use Cargo paths and have `publish = false`.
Download [Runtime Core 3.4](https://github.com/phuong-tran/coakka-publish/tree/main/coakka-runtime/native/releases/3.4%2B2af7d7bbff82400ef7a4193ea74e764c67c8e5e8)
separately. GitHub's source downloads contain the same sources as the
checkout. The optional combined archive named
`coakka-runtime-tauri-intents-3.4.1-source.tar.gz` has its own layout,
native libraries and deployment instructions.

Start with the [Rust command example](tauri-intents/examples/intent_command.rs).
It runs the adapter and Core from a terminal without opening a window.
Use Rust 1.77.2 or newer. If macOS rejects an unsigned executable with
Rust 1.77.2, use Rust 1.95.0 and a fresh build directory.

On Apple silicon, save `coakka-runtime-native-v2-3.4.tar.gz` from the
linked release in a new `$HOME/coakka-sdk` directory. Run these commands
from this repository's root. Stop if the checksum fails.

```sh
set -eu
sdk="$HOME/coakka-sdk"
archive="$sdk/coakka-runtime-native-v2-3.4.tar.gz"
sha=79e06520d250fb234ee3d8dc6413b65d10649dddf54840b55e13045a15395d0a
printf '%s  %s\n' "$sha" "$archive" | shasum -a 256 -c -
tar -xzf "$archive" -C "$sdk"
export COAKKA_RUNTIME_LIB="$sdk/coakka-runtime-native-v2-3.4/native/macos-aarch64/libcoakka_runtime_v2.dylib"
export CARGO_TARGET_DIR="$HOME/coakka-tauri-target"
cargo build --release --locked --manifest-path tauri-intents/Cargo.toml --example intent_command
"$CARGO_TARGET_DIR/release/examples/intent_command"
```

The example registers `installed.intent.echo`, sends JSON and checks the
returned ID, payload and message type. It prints `CoAkka installed intent ok`
with the Core revision and ABI, then drops the dispatcher and exits.
On other platforms, set `COAKKA_RUNTIME_LIB` to the absolute path of
the matching file below. On Windows, run `intent_command.exe`.

For an application next to this checkout, add both paths to the Rust
project's `Cargo.toml`. This lets the app construct `ConnectorStartSpec`
using the same types as the adapter.

```toml
[dependencies]
coakka-tauri-intents = { path = "../coakka-runtime-tauri/tauri-intents" }
coakka_runtime = { package = "coakka-runtime-rs", path = "../coakka-runtime-tauri/rust" }
```

## Compatibility and versions

Tauri Intents **3.4.1** uses **Runtime Core 3.4**, ABI **1**, build
`2af7d7bbff82400ef7a4193ea74e764c67c8e5e8`. Read `3.4.1` as Core generation `3.4`
and connector revision `1`. The revision can change while the Core stays fixed.

| Target under the SDK's `native/` directory | Library | Runtime floor |
| --- | --- | --- |
| linux-aarch64, linux-x86_64 | libcoakka_runtime_v2.so | glibc 2.36 |
| macos-aarch64 | libcoakka_runtime_v2.dylib | macOS 13 |
| windows-x86_64 | libcoakka_runtime_v2.dll | Windows 10 LTSC 2021 |
| windows-aarch64 | libcoakka_runtime_v2.dll | Windows 11 ARM64 |

Select the library for the process architecture. Windows ARM64 has focused
command and DLL checks under emulation on a Windows x64 host. Shared
Windows behavior was tested on native x64.

The Rust minimum applies to the adapter. Your Tauri dependency and system
WebView can require a newer toolchain.

## Upgrade or migrate

Update both source directories together and install the matching SDK.
Run `cargo check` in your app and commit its updated `Cargo.lock`.
Keep the Rust imports `coakka_tauri_intents` and `coakka_runtime`.
The standalone `coakka-runtime-rust` crate has a different Cargo
package identity. Passing its types to this path adapter can produce type
mismatches even when the versions agree.

## Features and guides

### WebView commands

The application registers and authorizes a Tauri command such as
`coakka_ask_intent`. Its Rust handler admits a bounded number of operations
and calls the synchronous `coakka_ask_intent_command` on a blocking executor.
See the [command implementation](tauri-intents/src/lib.rs) and
[working handler](tauri-intents/examples/intent_command.rs).

After registering the echo target from the quickstart and granting command
access to a trusted window, run this code in that window.

```js
import { invoke } from "@tauri-apps/api/core";

const intent = {
  intentId: "echo-1",
  source: "desktop",
  target: "installed.intent.echo",
  operation: "echo",
  payload: { message: "hello" },
  payloadIdentity: {
    messageType: "installed.echo.v1",
    schemaVersion: 1,
    format: "json",
  },
  timeoutMs: 2000,
};

const result = await invoke("coakka_ask_intent", { intent });
console.log(result.intentId, result.payload.echo.message);
```

Expected output with that handler is `echo-1 hello`. Use a unique
`intentId` for each concurrent operation. Resolve permissions using
the actual invoking window or frame. A supplied `source` is application
data and cannot establish caller identity.

The adapter uses two seconds when `timeoutMs` is omitted, rejects zero
and caps a positive value at 30 seconds. Core owns the resulting monotonic
deadline. The optional `headers` map is validated as application metadata.
The adapter does not forward it as transport headers.

### Connection strategy

Set the connection mode on `ConnectorStartSpec` before
`RuntimeIntentDispatcher::start(spec)`. Omit `connection_strategy` for
Core's multiplexing default, or select it explicitly with
`Some(TcpConnectionStrategySpec::new(TcpConnectionMode::MULTIPLEXING))`.
Inspect `dispatcher.runtime_startup_config()?.connection.mode`. Changing the
mode requires a new host. Core 3.4 supports up to 8 remote calls per batch
and 16 in-flight exchanges per multiplexed connection. The pool size counts
connections. The app's command limit and benchmark concurrency are separate
settings. See [connection strategies](https://github.com/phuong-tran/coakka-publish/blob/main/docs/coakka-runtime/reference/connection-strategies.md).

### TCP and credentials

Choose network and [TLS or mutual TLS](https://github.com/phuong-tran/coakka-publish/blob/main/docs/coakka-runtime/reference/tls-and-mtls.md)
settings in trusted Rust code before startup. Inspect accepted endpoints
with `dispatcher.runtime_network_config()?`. A new security mode requires a
new host. The dispatcher offers no WebView credential rotation command.
A separately owned Rust host can reload credentials in its current mode.

### Monitoring

Monitoring defaults to off. Set `spec.monitor` to
`Some(RuntimeMonitorOptions { enabled: true })` before startup to enable it.
Inspect `dispatcher.runtime_startup_config()?.monitor.enabled` and use
`dispatcher.runtime_client_stats()` for client counters. Decide which facts
the UI may see. See [Runtime monitoring](https://github.com/phuong-tran/coakka-publish/blob/main/docs/coakka-runtime/operations/runtime-monitoring.md).

### Causal errors

`IntentError.cause` retains the original typed Rust error in
`IntentErrorCause::Runtime`. The Rust error chain exposes the same
cause. In JavaScript, branch on `cause.kind`.
Core status errors carry exact `operation` and numeric `status`. Unknown status
values are preserved. Host, I/O, codec, handler panic and typed timeout outcomes
remain distinct and do not acquire a fabricated Core status. Intent validation,
JSON projection and application failures have their own kinds. Use
`IntentError::application` for an application handler's failure.

Deadletters carry Core's original target, numeric reason, generation, resolved
endpoint, attempt count and transport metadata. Connection/security refusal
includes Core's active configuration after the refusal.
All signed/unsigned 64-bit fields in this JSON error projection are decimal
strings, including masks and generations. Use `BigInt` when arithmetic
is needed. 32-bit codes remain numbers. Error projection does not echo the
original request body. Applications must still authorize access to diagnostic
details and non-secret configuration. `message` is diagnostic text only.

If a registered JSON handler returns an error, the Rust callback logs the
failure and supplies no reply. The original caller can time out. For a
business rejection that the UI needs to display, design an explicit reply
payload.

### File and Stream Lane

Use [File Lane](https://github.com/phuong-tran/coakka-samples/blob/main/docs/coakka-runtime/guides/runtime-file-transfer.md)
and [Stream Lane](https://github.com/phuong-tran/coakka-samples/blob/main/docs/coakka-runtime/guides/runtime-streaming.md)
from trusted Rust application code. Keep file paths, callback handles and
[owner grants](https://github.com/phuong-tran/coakka-samples/blob/main/docs/coakka-runtime/reference/runtime-lane-owner-grants.md)
out of WebView commands. Return only the application facts the window needs.

### Shutdown

Stop admitting commands and join accepted blocking work before dropping
the last dispatcher. Clones share the same host. Closing a window or
dropping a JavaScript promise does not cancel an accepted Core request.
A reply can reach Rust after the original window has disappeared.

## Deployment

Bundle the selected library with your desktop app and keep its license
files. For a framework resource directory, resolve the exact library path
in trusted Rust code, call `RuntimeHost::start_with_runtime_lib` and pass
that host to `RuntimeIntentDispatcher::new`. Your app owns signing,
installer tests and WebView permissions. Keep desktop integrations
separate from services on the LAN or in containers.

## Samples, benchmarks and support

- [CoAkka Samples](https://github.com/phuong-tran/coakka-samples) contains runnable examples and guides.
- [CoAkka Publish](https://github.com/phuong-tran/coakka-publish) contains native releases, manifests and [benchmark results](https://github.com/phuong-tran/coakka-publish/blob/main/coakka-runtime/benchmark/README.md).
- Email [support@coakka.io](mailto:support@coakka.io) for technical help and [contact@coakka.io](mailto:contact@coakka.io) for general inquiries.
- Report security issues privately through the [support channel](https://github.com/phuong-tran/coakka-samples/blob/main/docs/common/contact-and-support.md).

The [integration guide](https://github.com/phuong-tran/coakka-samples/blob/main/docs/coakka-runtime/guides/ai-assisted-integration.md)
describes how to select matching package and application examples.

## Sponsorship

Support CoAkka through [GitHub Sponsors](https://github.com/sponsors/phuong-tran)
or [Ko-fi](https://ko-fi.com/phuongnamtran).

For sponsorship or licensing, contact [contact@coakka.io](mailto:contact@coakka.io).

## License

**Free for application use, including commercial and production use.**

The adapter, paired Rust connector and example use the
[Apache License, Version 2.0](LICENSE). The separate native SDK uses the
[CoAkka Native Artifact License 1.2](NATIVE-LICENSE.md).
Its terms permit ordinary application and SaaS use. Selling or offering
CoAkka itself as a managed runtime or infrastructure requires a separate
agreement. See the [file-scope map](PACKAGE-LICENSE.md) and [NOTICE](NOTICE).
