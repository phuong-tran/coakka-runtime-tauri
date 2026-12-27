//! End-to-end request/reply connector smoke executable.

#![deny(missing_docs)]

use std::time::Duration;

use coakka_runtime::{
    CoAkkaError, ConnectorStartSpec, DeliveryHint, PayloadIdentity, RouteSpec, RuntimeHost,
    TcpConnectionMode,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut spec = ConnectorStartSpec::new("rust-smoke", "rust-smoke-node");
    spec.queue_capacity = 64;
    spec.separate_delivered_request_lane = true;
    spec.routes = vec![RouteSpec::single_local("svc.echo", "127.0.0.1", 19191)];
    let capabilities = RuntimeHost::read_runtime_capabilities("")?;
    let runtime = RuntimeHost::start(spec)?;
    runtime.register_handler("svc.echo", |request| {
        let payload = request.payload_utf8();
        RuntimeHost::make_json_reply_from_request_identity(
            &request,
            "svc.echo",
            format!(r#"{{"echo":{payload}}}"#),
        )
        .ok()
    })?;

    let identity = PayloadIdentity::json("demo.echo.request.v1", 1);
    let response = runtime.ask_json(
        "rust-smoke",
        "svc.echo",
        r#"{"message":"hello-rust-runtime"}"#,
        identity.clone(),
        Duration::from_secs(2),
        "echo",
        DeliveryHint::RequireLocal,
    )?;

    let saw_route_miss = match runtime.ask_json(
        "rust-smoke",
        "svc.missing",
        r#"{"message":"missing"}"#,
        identity,
        Duration::from_secs(2),
        "missing",
        DeliveryHint::RequireLocal,
    ) {
        Err(CoAkkaError::Deadletter(deadletter)) => {
            deadletter.reason == "DEADLETTER_REASON_ROUTE_MISS"
        }
        _ => false,
    };

    if !response.payload_utf8().contains("hello-rust-runtime") {
        return Err("response should contain echo payload".into());
    }
    if !saw_route_miss {
        return Err("route miss should surface as a matched deadletter".into());
    }

    let info = runtime.runtime_info()?;
    let config = runtime.runtime_config()?;
    let startup = runtime.runtime_startup_config()?;
    let delivery = runtime.runtime_delivery_config()?;
    let stats = runtime.client_stats();
    if info.abi_version != 1 {
        return Err(format!("unexpected ABI version {}", info.abi_version).into());
    }
    if config.route_count != 1 {
        return Err(format!("expected one route, got {}", config.route_count).into());
    }
    if runtime.runtime_capabilities()? != capabilities {
        return Err("runtime capability snapshot mismatch".into());
    }
    if startup.execution.requested_policy != 0
        || startup.connection.mode != TcpConnectionMode::MULTIPLEXING
        || startup.connection.explicitly_configured_fields != 0
    {
        return Err("Core defaults must select AUTO and MULTIPLEXING".into());
    }
    if info.git_commit != "2af7d7bbff82400ef7a4193ea74e764c67c8e5e8"
        || !delivery.compiled
        || delivery.request_mode != 2
        || delivery.response_mode != 2
        || delivery.remote_batch_max_calls != 8
        || delivery.slot_capacity != 16
        || delivery.byte_capacity != 4 * 1024 * 1024
    {
        return Err("sealed Core AUTO/MULTIPLEXING owned-engine facts disagree".into());
    }
    if stats.delivered_requests != 1
        || stats.matched_responses != 1
        || stats.matched_deadletters != 1
    {
        return Err(format!("unexpected client stats: {:?}", stats).into());
    }

    println!("CoAkka Rust runtime smoke ok");
    println!(
        "runtime={} git={} backend={} lib={}",
        info.runtime_version,
        info.git_commit,
        info.delivery_backend,
        runtime.runtime_lib_path().display()
    );
    println!(
        "capabilities={} cpu_policy={} connection_mode={} delivery={}/{} response={} delivered={} matched={} deadletters={}",
        capabilities.effective_capabilities.0,
        startup.execution.requested_policy,
        startup.connection.mode.0,
        delivery.request_mode,
        delivery.response_mode,
        response.payload_utf8(),
        stats.delivered_requests,
        stats.matched_responses,
        stats.matched_deadletters
    );
    Ok(())
}
