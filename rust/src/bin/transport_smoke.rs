//! Transport policy, capability, and layout evidence executable.

#![deny(missing_docs)]

use std::env;
use std::path::Path;

use coakka_runtime::{
    CoAkkaError, CoAkkaStatus, ConnectorStartSpec, RouteSpec, RuntimeCapabilities, RuntimeHost,
    RuntimeTransportAbi, RuntimeTransportAbiSizes, TcpConnectionMode, TcpConnectionStrategySpec,
    TcpConnectionValidationCode, TcpSecurityMode, TcpSecuritySpec, TcpSecurityValidationCode,
};

fn start_spec(
    suffix: &str,
    connection: Option<TcpConnectionStrategySpec>,
    security: Option<TcpSecuritySpec>,
) -> ConnectorStartSpec {
    let mut spec =
        ConnectorStartSpec::new("connector-rust-transport-smoke", format!("node-{suffix}"));
    spec.routes = vec![RouteSpec::single_local("svc.echo", "127.0.0.1", 19550)];
    spec.connection_strategy = connection;
    spec.security = security;
    spec
}

fn tls_spec(root: &Path, generation: u64, credential_id: &str, key_name: &str) -> TcpSecuritySpec {
    let mut spec = TcpSecuritySpec::new(TcpSecurityMode::TLS);
    spec.credential_generation = generation;
    spec.credential_id = credential_id.to_string();
    spec.ca_certificate_file = root.join("ca.pem").to_string_lossy().to_string();
    spec.identity_certificate_file = root.join("server.pem").to_string_lossy().to_string();
    spec.private_key_file = root.join(key_name).to_string_lossy().to_string();
    spec
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let expected_sizes = RuntimeTransportAbiSizes {
        capabilities: 48,
        connection_options: 48,
        connection_validation: 40,
        connection_config: 72,
        connection_apply_result: 136,
        security_options: 72,
        security_validation: 24,
        security_config: 40,
        security_identity: 248,
        security_info: 296,
        security_apply_result: 344,
    };
    let actual_sizes = RuntimeTransportAbi::sizes();
    if actual_sizes != expected_sizes {
        return Err(format!("transport ABI size drift: {actual_sizes:?}").into());
    }

    let runtime_library = env::var("COAKKA_RUNTIME_LIB")?;
    let capabilities = RuntimeHost::read_runtime_capabilities(&runtime_library)?;
    let mode = if capabilities
        .effective_capabilities
        .supports(RuntimeCapabilities::TCP_BOUNDED_POOL)
    {
        TcpConnectionMode::BOUNDED_POOL
    } else {
        TcpConnectionMode::PER_EXCHANGE
    };

    let invalid_mode = TcpConnectionStrategySpec::new(TcpConnectionMode(999));
    match RuntimeHost::start_with_runtime_lib(
        start_spec("unknown", Some(invalid_mode), None),
        &runtime_library,
    ) {
        Err(CoAkkaError::TcpConnectionValidation(result))
            if result.status == CoAkkaStatus::INVALID_ARGUMENT
                && result.code == TcpConnectionValidationCode::UNKNOWN_MODE => {}
        Ok(_) => return Err("unknown connection mode should be rejected".into()),
        Err(error) => return Err(format!("unexpected unknown-mode result: {error}").into()),
    }

    let mut invalid_plaintext = TcpSecuritySpec::new(TcpSecurityMode::PLAINTEXT);
    invalid_plaintext.credential_generation = 1;
    invalid_plaintext.credential_id = "must-not-be-ignored".to_string();
    match RuntimeHost::start_with_runtime_lib(
        start_spec("plaintext-fields", None, Some(invalid_plaintext)),
        &runtime_library,
    ) {
        Err(CoAkkaError::TcpSecurityApply(result))
            if result.status == CoAkkaStatus::INVALID_ARGUMENT
                && result.validation_code == TcpSecurityValidationCode::FIELD_NOT_APPLICABLE
                && result.active_security.credential_generation == 0 => {}
        Ok(_) => return Err("plaintext credential fields should be rejected".into()),
        Err(error) => return Err(format!("unexpected plaintext result: {error}").into()),
    }

    let mut nul_security = TcpSecuritySpec::new(TcpSecurityMode::PLAINTEXT);
    nul_security.credential_id = "truncated\0credential".to_string();
    match RuntimeHost::start_with_runtime_lib(
        start_spec("nul", None, Some(nul_security)),
        &runtime_library,
    ) {
        Err(CoAkkaError::InvalidArgument(message)) if message.contains("must not contain NUL") => {}
        Ok(_) => return Err("NUL credential ID should be rejected locally".into()),
        Err(error) => return Err(format!("unexpected NUL result: {error}").into()),
    }

    {
        let runtime = RuntimeHost::start_with_runtime_lib(
            start_spec(
                "startup",
                Some(TcpConnectionStrategySpec::new(mode)),
                Some(TcpSecuritySpec::new(TcpSecurityMode::PLAINTEXT)),
            ),
            &runtime_library,
        )?;
        if runtime.runtime_capabilities()? != capabilities {
            return Err("host capability snapshot mismatch".into());
        }
        if runtime
            .startup_tcp_connection_config()
            .map_or(true, |config| config.mode != mode)
            || runtime
                .startup_tcp_security_result()
                .map_or(true, |result| !result.applied())
        {
            return Err("explicit startup transport result missing".into());
        }
        if runtime.tcp_connection_config()?.mode != mode {
            return Err("unexpected effective connection mode".into());
        }
        let rejected = runtime.apply_tcp_connection_strategy(&TcpConnectionStrategySpec::new(
            TcpConnectionMode::PER_EXCHANGE,
        ))?;
        if rejected.status != CoAkkaStatus::BAD_STATE
            || rejected.changed
            || rejected.active_config.mode != mode
        {
            return Err("post-start connection rejection changed active state".into());
        }
    }

    let fixture_root = env::var("COAKKA_TLS_FIXTURE_ROOT").ok();
    let mut tls_executed = false;
    if let Some(fixture_root) = fixture_root.as_deref().filter(|_| {
        capabilities
            .effective_capabilities
            .supports(RuntimeCapabilities::TCP_TLS)
    }) {
        let fixture_root = Path::new(fixture_root);
        let runtime = RuntimeHost::start_with_runtime_lib(
            start_spec(
                "tls",
                None,
                Some(tls_spec(fixture_root, 1, "rust-generation-1", "server.key")),
            ),
            &runtime_library,
        )?;
        let startup = runtime
            .startup_tcp_security_result()
            .ok_or("TLS startup apply missing")?;
        if !startup.applied()
            || startup.active_security.credential_generation != 1
            || startup.active_security.identity_fingerprint_sha256.len() != 64
        {
            return Err("unexpected TLS startup state".into());
        }

        let rejected = runtime.apply_tcp_security(&tls_spec(
            fixture_root,
            2,
            "rust-generation-2-bad",
            "client.key",
        ))?;
        if rejected.status != CoAkkaStatus::INVALID_ARGUMENT
            || rejected.changed
            || rejected.active_security.credential_generation != 1
        {
            return Err("bad TLS reload should preserve generation 1".into());
        }

        let applied = runtime.apply_tcp_security(&tls_spec(
            fixture_root,
            2,
            "rust-generation-2",
            "server.key",
        ))?;
        if !applied.applied()
            || !applied.changed
            || applied.active_security.credential_generation != 2
        {
            return Err("valid TLS reload should publish generation 2".into());
        }
        tls_executed = true;
    }

    println!("CoAkka Rust transport smoke ok");
    println!(
        "capabilities={} mode={} tls_executed={tls_executed}",
        capabilities.effective_capabilities.0, mode.0
    );
    Ok(())
}
