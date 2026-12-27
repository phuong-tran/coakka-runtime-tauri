# coakka-runtime-tauri

![CoAkka](https://raw.githubusercontent.com/phuong-tran/coakka-samples/a539dfcd7dc8d93c5b1c61b1324899af13d47ca6/docs/common/assets/brand/coakka-logo.png)

**Your work. Your language. Connected.**

CoAkka Runtime for Tauri 3.4.2 lets a Tauri 2 WebView
ask a named service for a JSON reply. Your Rust command authorizes the
caller. CoAkka Runtime routes the request and matches the reply.

[CoAkka Portal](https://coakka.io) · [Source code](https://github.com/phuong-tran/coakka-runtime-tauri) · [Benchmarks](https://github.com/phuong-tran/coakka-publish/blob/main/coakka-runtime/benchmark/README.md) · [Replay guide](https://github.com/phuong-tran/coakka-publish/blob/main/docs/pi5-benchmark-quickstart.md)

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

Use Rust 1.77.2 or newer. This example runs the Rust side of a Tauri
command from a terminal without opening a window. Your desktop app
supplies Tauri and the WebView.

Cargo installs the matching Core library through the Rust connector.
Use the MSVC toolchain on Windows. No separate SDK download is required.

```sh
cargo new --bin intent_command
cd intent_command
cargo add coakka-runtime-tauri@=3.4.2
cargo add coakka-runtime-rust@=3.4.2 --rename coakka_runtime
cargo add serde_json@=1.0.151
```

The adapter uses `coakka-runtime-rust` 3.4.2. Add it directly to your
application so you can construct `ConnectorStartSpec` using the same
Rust types as the dispatcher. Replace `src/main.rs` with the packaged
`intent_command` example.

```rust
use coakka_runtime::{ConnectorStartSpec, RouteSpec, TcpConnectionMode};
use coakka_tauri_intents::{
    coakka_ask_intent_command, IntentEnvelope, IntentPayloadIdentity, RuntimeIntentDispatcher,
};
use serde_json::json;
use std::collections::HashMap;

fn main() {
    let target = "installed.intent.echo";
    let mut spec = ConnectorStartSpec::new("installed-intent", "installed-intent-node");
    spec.routes = vec![RouteSpec::single_local(target, "127.0.0.1", 19411)];
    let dispatcher = RuntimeIntentDispatcher::start(spec).expect("start installed dispatcher");
    let info = dispatcher.runtime_info().unwrap();
    assert_eq!(info.abi_version, 1);
    assert_eq!(info.git_commit, "2af7d7bbff82400ef7a4193ea74e764c67c8e5e8");
    let startup = dispatcher.runtime_startup_config().unwrap();
    assert_eq!(startup.execution.requested_policy, 0);
    assert_eq!(startup.connection.mode, TcpConnectionMode::MULTIPLEXING);
    assert_eq!(startup.connection.explicitly_configured_fields, 0);
    let delivery = dispatcher.runtime_delivery_config().unwrap();
    assert!(delivery.compiled);
    assert_eq!((delivery.request_mode, delivery.response_mode), (2, 2));
    assert_eq!(
        (
            delivery.remote_batch_max_calls,
            delivery.slot_capacity,
            delivery.byte_capacity
        ),
        (8, 16, 4 * 1024 * 1024)
    );
    dispatcher
        .register_json_handler(target, |request| {
            Ok(json!({"operation": request.operation, "echo": request.payload}))
        })
        .unwrap();
    let result = coakka_ask_intent_command(
        &dispatcher,
        IntentEnvelope {
            intent_id: "installed-1".into(),
            source: "installed-ui".into(),
            target: target.into(),
            operation: "echo".into(),
            payload: json!({"message":"installed-Unicode"}),
            payload_identity: IntentPayloadIdentity::json("installed.echo.v1", 1),
            timeout_ms: Some(2_000),
            headers: HashMap::new(),
        },
    )
    .unwrap();
    assert_eq!(result.intent_id, "installed-1");
    assert_eq!(result.payload["operation"], "echo");
    assert_eq!(result.payload["echo"]["message"], "installed-Unicode");
    assert_eq!(result.runtime.message_type, "installed.echo.v1");
    println!(
        "CoAkka installed intent ok Core={} ABI={} AUTO=0 MULTIPLEX=3 owned=2/2",
        info.git_commit, info.abi_version
    );
}
```

Run `cargo run --locked`. The program registers `installed.intent.echo`,
sends JSON and checks the returned ID, payload and message type. It prints
`CoAkka installed intent ok` with the Core revision and ABI, then drops
the dispatcher and exits.

## Compatibility and versions

Tauri Intents **3.4.2** uses **Runtime Core 3.4**, ABI **1**, build
`2af7d7bbff82400ef7a4193ea74e764c67c8e5e8`. Read `3.4.2` as Core generation `3.4`
and adapter revision `2`. The matching Rust connector is pinned to `3.4.2`.

| Target under `native/` | Library | Runtime floor |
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

If you installed the [GitHub source pair](https://github.com/phuong-tran/coakka-runtime-tauri),
replace both path dependencies in `Cargo.toml` together. Use these
entries under `[dependencies]` for the registry packages.

```toml
coakka-runtime-tauri = "=3.4.2"
coakka_runtime = { package = "coakka-runtime-rust", version = "=3.4.2" }
```

Keep the imports `coakka_tauri_intents` and `coakka_runtime`. The older
path packages `coakka-tauri-intents` and `coakka-runtime-rs` have
different Cargo identities. Mixing the path and registry connectors can
cause type errors even at the same version. Run `cargo check` and commit the updated `Cargo.lock`.

## Features and guides

### WebView commands

The application registers and authorizes a Tauri command such as
`coakka_ask_intent`. Its Rust handler admits a bounded number of operations
and calls the synchronous `coakka_ask_intent_command` on a blocking executor.
See the [command implementation](https://github.com/phuong-tran/coakka-runtime-tauri/blob/781a10752734d51f318043ee39529c727a48009d/tauri-intents/src/lib.rs) and
[working handler](https://github.com/phuong-tran/coakka-runtime-tauri/blob/781a10752734d51f318043ee39529c727a48009d/tauri-intents/examples/intent_command.rs).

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

For a standalone desktop bundle, copy the native library from the
[Rust connector build output](https://github.com/phuong-tran/coakka-runtime-rust#deployment).
Preserve the `native/<target>/<library>` layout beside the executable
and include its license and notices. For a framework resource directory, resolve the exact library path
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

[GitHub Sponsors](https://github.com/sponsors/phuong-tran) or [Ko-fi](https://ko-fi.com/phuongnamtran).
For sponsorship or licensing, contact [contact@coakka.io](mailto:contact@coakka.io).

## License

**Free for application use, including commercial and production use.**

The adapter, paired Rust connector and example use the
[Apache License, Version 2.0](https://github.com/phuong-tran/coakka-runtime-tauri/blob/main/LICENSE). The bundled native library uses the
[CoAkka Native Artifact License 1.2](https://github.com/phuong-tran/coakka-runtime-tauri/blob/main/NATIVE-LICENSE.md).
Its terms permit ordinary application and SaaS use. Selling or offering
CoAkka itself as a managed runtime or infrastructure requires a separate
agreement. See the [file-scope map](https://github.com/phuong-tran/coakka-runtime-tauri/blob/main/PACKAGE-LICENSE.md) and [NOTICE](https://github.com/phuong-tran/coakka-runtime-tauri/blob/main/NOTICE).
