//! Live end-to-end integration tests for `subrosa-core` over the Tor network
//! (v3 Onion Services) and behind a local RFC 7231 HTTP CONNECT proxy with Basic auth.
//!
//! Run explicitly with:
//! `cargo test --package subrosa-core --test tor_e2e -- --ignored --nocapture`

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STD};
use secrecy::SecretString;
use subrosa_core::{
    crypto::FRAME_BLOCK_SIZE,
    engine::{InboundAction, SubrosaEngine},
    error::{Result, SubrosaError},
    keystore::{Argon2Params, Argon2idMasterPasswordProvider},
    storage::current_unix_ts,
    transport::{
        InviteStreamExchange, InviteStreamReply, NetworkConfig, ProxyConfig, SubrosaTransport,
        TransportMode,
    },
};
use tempfile::tempdir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::JoinHandle,
};

#[derive(Debug, Default)]
struct ProxyStats {
    requests_seen: AtomicUsize,
    auth_407: AtomicUsize,
    upstream_502: AtomicUsize,
    tunnels_200: AtomicUsize,
}

async fn start_test_http_connect_proxy(
    required_auth: Option<(&str, &str)>,
) -> Result<(SocketAddr, Arc<ProxyStats>, JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let stats = Arc::new(ProxyStats::default());
    let expected_b64 = required_auth.map(|(u, p)| BASE64_STD.encode(format!("{u}:{p}")));

    let stats_clone = Arc::clone(&stats);
    let handle = tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let expected = expected_b64.clone();
            let st = Arc::clone(&stats_clone);
            tokio::spawn(async move {
                let _ = handle_proxy_client(&mut client, expected.as_deref(), st).await;
            });
        }
    });

    Ok((addr, stats, handle))
}

async fn handle_proxy_client(
    client: &mut TcpStream,
    expected_b64: Option<&str>,
    stats: Arc<ProxyStats>,
) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    loop {
        let n = client.read(&mut byte).await?;
        if n == 0 {
            return Ok(());
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
        if buf.len() > 16_384 {
            return Ok(());
        }
    }

    let req_str = String::from_utf8_lossy(&buf);
    let mut lines = req_str.lines();
    let Some(request_line) = lines.next() else {
        return Ok(());
    };
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    stats.requests_seen.fetch_add(1, Ordering::SeqCst);
    if !method.eq_ignore_ascii_case("CONNECT") || target.is_empty() {
        client
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
            .await?;
        client.flush().await?;
        return Ok(());
    }

    if let Some(expected) = expected_b64 {
        let authorized = lines.any(|line| {
            line.split_once(':').is_some_and(|(k, v)| {
                k.trim().eq_ignore_ascii_case("proxy-authorization")
                    && v.trim()
                        .split_once(' ')
                        .is_some_and(|(scheme, token)| {
                            scheme.eq_ignore_ascii_case("basic") && token.trim() == expected
                        })
            })
        });
        if !authorized {
            stats.auth_407.fetch_add(1, Ordering::SeqCst);
            client
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"subrosa\"\r\nContent-Length: 0\r\n\r\n",
                )
                .await?;
            client.flush().await?;
            return Ok(());
        }
    }

    let Ok(Ok(mut upstream)) =
        tokio::time::timeout(Duration::from_secs(8), TcpStream::connect(target)).await
    else {
        stats.upstream_502.fetch_add(1, Ordering::SeqCst);
        client
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            .await?;
        client.flush().await?;
        return Ok(());
    };

    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    client.flush().await?;
    stats.tunnels_200.fetch_add(1, Ordering::SeqCst);
    let _ = tokio::io::copy_bidirectional(client, &mut upstream).await;
    Ok(())
}

async fn flush_with_tor_retries(
    engine: &SubrosaEngine,
    transport: &SubrosaTransport,
) -> Result<()> {
    for _ in 0..8 {
        let stats = engine.flush_outbound(transport).await?;
        if stats.acked > 0 || stats.attempted == 0 {
            return Ok(());
        }
        // Reset retry window for test speed and wait briefly for HsDir propagation.
        let now = subrosa_core::storage::current_unix_ts() + 600;
        let _ = subrosa_core::queue::process_due_queue_items(engine.storage(), transport, now).await?;
        if engine.storage().list_due_outbound(now + 600)?.is_empty() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(6)).await;
    }
    Err(SubrosaError::Transport(
        "failed to deliver queued frames over onion service after retries".into(),
    ))
}

async fn recv_and_process(
    engine: &SubrosaEngine,
    rx: &mut mpsc::Receiver<Vec<u8>>,
) -> Result<InboundAction> {
    let frame = tokio::time::timeout(Duration::from_secs(90), rx.recv())
        .await
        .map_err(|_| SubrosaError::Transport("timed out waiting for inbound onion frame".into()))?
        .ok_or_else(|| SubrosaError::Transport("inbound frame channel closed".into()))?;
    assert_ne!(frame, Vec::<u8>::new());
    assert_eq!(frame.len() % FRAME_BLOCK_SIZE, 0);
    engine.process_incoming_wire_frame(&frame)
}

async fn reply_to_invite_exchange(
    engine: &SubrosaEngine,
    rx: &mut mpsc::Receiver<InviteStreamExchange>,
) -> Result<()> {
    let (frame, tx) = tokio::time::timeout(Duration::from_secs(90), rx.recv())
        .await
        .map_err(|_| SubrosaError::Transport("timed out waiting for invite exchange".into()))?
        .ok_or_else(|| SubrosaError::Transport("invite exchange channel closed".into()))?;
    let reply: InviteStreamReply = engine.handle_incoming_invite_exchange(&frame)?;
    tx.send(reply)
        .map_err(|_| SubrosaError::Transport("invite reply channel closed".into()))
}

async fn start_direct_chat_by_invite(
    alice: &mut SubrosaEngine,
    bob: &mut SubrosaEngine,
    alice_transport: &SubrosaTransport,
    bob_transport: &SubrosaTransport,
) -> Result<String> {
    let (invite_tx, mut invite_rx) = mpsc::channel(16);
    let invite_endpoint = bob_transport
        .ensure_invite_exchange_endpoint(1, invite_tx)
        .await?;
    bob_transport
        .wait_until_invite_reachable(Duration::from_secs(150))
        .await?;
    let invite = bob.create_compact_one_time_invite(&invite_endpoint, 3600)?;
    let (compact, endpoint, ephemeral, request) =
        SubrosaEngine::prepare_compact_invite_fetch(&invite, current_unix_ts())?;
    let (response, ()) = tokio::try_join!(
        alice_transport.exchange_invite_frame(&endpoint, &request),
        reply_to_invite_exchange(bob, &mut invite_rx),
    )?;
    let bundle = SubrosaEngine::verify_fetched_invite_response(&compact, &ephemeral, &response)?;
    let (conv_id, _, code_ab) = alice.accept_one_time_invite_and_start_chat(bundle, Some("Bob"))?;
    tokio::try_join!(
        flush_with_tor_retries(alice, alice_transport),
        reply_to_invite_exchange(bob, &mut invite_rx),
    )?;
    assert_eq!(
        bob.compute_conversation_safety_code(&conv_id)?.as_deref(),
        Some(code_ab.as_str())
    );
    Ok(conv_id)
}

async fn run_two_peer_tor_conversation(
    alice_net: NetworkConfig,
    bob_net: NetworkConfig,
) -> Result<()> {
    let alice_dir = tempdir()?;
    let bob_dir = tempdir()?;

    let (alice_tx, mut alice_rx) = mpsc::channel(16);
    let (bob_tx, mut bob_rx) = mpsc::channel(16);

    let alice_state = alice_dir.path().join("arti-state");
    let alice_cache = alice_dir.path().join("arti-cache");
    let bob_state = bob_dir.path().join("arti-state");
    let bob_cache = bob_dir.path().join("arti-cache");

    let start_bob = || {
        SubrosaTransport::start(
            &bob_state,
            &bob_cache,
            &bob_net,
            "subrosa-bob",
            bob_tx.clone(),
        )
    };
    let (alice_transport, bob_transport) = tokio::time::timeout(Duration::from_secs(180), async {
        tokio::try_join!(
            SubrosaTransport::start(
                &alice_state,
                &alice_cache,
                &alice_net,
                "subrosa-alice",
                alice_tx,
            ),
            start_bob(),
        )
    })
    .await
    .map_err(|_| SubrosaError::Transport("timed out bootstrapping Tor clients".into()))??;

    tokio::try_join!(
        alice_transport.wait_until_reachable(Duration::from_secs(150)),
        bob_transport.wait_until_reachable(Duration::from_secs(150)),
    )?;

    let alice_ks = Argon2idMasterPasswordProvider::new(
        SecretString::from("alice-passphrase-e2e"),
        Argon2Params::fast_for_tests(),
    );
    let bob_ks = Argon2idMasterPasswordProvider::new(
        SecretString::from("bob-passphrase-e2e"),
        Argon2Params::fast_for_tests(),
    );

    let mut alice = SubrosaEngine::open_or_initialize(
        &alice_dir.path().join("subrosa.db"),
        &alice_dir.path().join("salt.bin"),
        &alice_ks,
        "Alice",
        "Alice Mac",
        alice_transport.local_endpoint(),
    )?;
    let mut bob = SubrosaEngine::open_or_initialize(
        &bob_dir.path().join("subrosa.db"),
        &bob_dir.path().join("salt.bin"),
        &bob_ks,
        "Bob",
        "Bob Mac",
        bob_transport.local_endpoint(),
    )?;

    let conv_id =
        start_direct_chat_by_invite(&mut alice, &mut bob, &alice_transport, &bob_transport).await?;

    if alice_net.proxy.is_none() {
        bob_transport.pause_until_path_returns();
    }
    let queued = alice.queue_text_message(&conv_id, "Hallo Bob über Subrosa PQ-MLS!")?;
    if alice_net.proxy.is_none() {
        // Use the same wake path as the desktop integration, preserving the receiver identity.
        let endpoint = bob_transport.local_endpoint().clone();
        bob_transport.wake_after_path_change();
        assert_eq!(bob_transport.local_endpoint(), &endpoint);
    }
    flush_with_tor_retries(&alice, &alice_transport).await?;
    assert!(matches!(
        recv_and_process(&bob, &mut bob_rx).await?,
        InboundAction::MessageReceived { .. }
    ));

    let bob_msgs = bob.storage().list_messages(&conv_id)?;
    assert_eq!(bob_msgs.len(), 1);
    assert_eq!(bob_msgs[0].body_text, "Hallo Bob über Subrosa PQ-MLS!");
    assert_eq!(bob_msgs[0].message_id, queued);

    // 3. Bob -> Alice reply over live Tor.
    bob.queue_text_message(&conv_id, "Antwort von Bob über denselben Tunnel!")?;
    flush_with_tor_retries(&bob, &bob_transport).await?;
    assert!(matches!(
        recv_and_process(&alice, &mut alice_rx).await?,
        InboundAction::MessageReceived { .. }
    ));

    let alice_msgs = alice.storage().list_messages(&conv_id)?;
    assert_eq!(alice_msgs.len(), 2);
    assert_eq!(
        alice_msgs[1].body_text,
        "Antwort von Bob über denselben Tunnel!"
    );

    drop(alice_transport);
    drop(bob_transport);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "live Tor network E2E"]
async fn test_two_instances_over_tor_onion_service() -> Result<()> {
    run_two_peer_tor_conversation(NetworkConfig::default(), NetworkConfig::default()).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "live Tor network E2E"]
async fn test_tor_behind_local_http_connect_proxy_with_auth() -> Result<()> {
    let (proxy_addr, stats, proxy_task) =
        start_test_http_connect_proxy(Some(("corp_user", "corp_pass_2026"))).await?;

    let alice_net = NetworkConfig {
        mode: TransportMode::Direct,
        bridge_lines: Vec::new(),
        pt_binary_path: None,
        proxy: Some(ProxyConfig {
            scheme: "http".into(),
            host: proxy_addr.ip().to_string(),
            port: proxy_addr.port(),
            username: Some("corp_user".into()),
            password: Some(SecretString::from("corp_pass_2026")),
        }),
    };

    let res = run_two_peer_tor_conversation(alice_net, NetworkConfig::default()).await;
    proxy_task.abort();
    let total_requests = stats.requests_seen.load(Ordering::SeqCst);
    let auth_407 = stats.auth_407.load(Ordering::SeqCst);
    let upstream_502 = stats.upstream_502.load(Ordering::SeqCst);
    let tunnels_200 = stats.tunnels_200.load(Ordering::SeqCst);

    if let Err(err) = res {
        return Err(SubrosaError::Transport(format!(
            "{err}; proxy_stats(requests={total_requests}, auth_407={auth_407}, upstream_502={upstream_502}, tunnels_200={tunnels_200})"
        )));
    }

    assert_eq!(auth_407, 0, "expected zero 407 auth failures");
    assert!(
        tunnels_200 > 0,
        "expected Arti to tunnel outbound Tor connections through local HTTP CONNECT proxy (requests={total_requests}, upstream_502={upstream_502})"
    );
    Ok(())
}

/// Restarting the transport inside one process must re-attach to the running Tor client and
/// onion service: Arti keeps their on-disk locks for the lifetime of the process.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "live Tor network E2E"]
async fn test_restart_in_same_process_keeps_endpoint_reachable() -> Result<()> {
    let dir = tempdir()?;
    let (state, cache) = (dir.path().join("a-state"), dir.path().join("a-cache"));
    let seed = [7u8; 32];
    let direct = NetworkConfig {
        mode: TransportMode::Direct,
        bridge_lines: Vec::new(),
        pt_binary_path: None,
        proxy: None,
    };

    let (sender_tx, _sender_rx) = mpsc::channel(8);
    let sender = SubrosaTransport::start(
        &dir.path().join("b-state"),
        &dir.path().join("b-cache"),
        &direct,
        "restart-sender",
        sender_tx,
    )
    .await?;

    for round in 0..2 {
        let (tx, mut rx) = mpsc::channel(8);
        let node =
            SubrosaTransport::start_with_seed(&state, &cache, &direct, "subrosa-node", Some(seed), tx)
                .await?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(240);
        loop {
            match sender.send_frame(node.local_endpoint(), &vec![0u8; FRAME_BLOCK_SIZE]).await {
                Ok(()) => break,
                Err(_) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                }
                Err(err) => return Err(err),
            }
        }
        let received = tokio::time::timeout(Duration::from_secs(10), rx.recv()).await;
        assert!(matches!(received, Ok(Some(_))), "round {round}: frame not delivered");
        drop(node);
    }

    let mut with_proxy = direct.clone();
    with_proxy.proxy = Some(ProxyConfig {
        scheme: "http".into(),
        host: "127.0.0.1".into(),
        port: 9,
        username: None,
        password: None,
    });
    let (tx, _rx) = mpsc::channel(8);
    let changed_proxy =
        SubrosaTransport::start_with_seed(&state, &cache, &with_proxy, "subrosa-node", Some(seed), tx)
            .await;
    assert!(
        matches!(changed_proxy, Err(SubrosaError::Transport(ref msg)) if msg.contains("restart required")),
        "a changed direct proxy must ask for an app restart"
    );
    Ok(())
}

/// Startet frisch (ohne Verzeichnis-Cache) nur über die eingebauten Brücken eines Modus.
async fn bootstrap_over_builtin_bridges(mode: TransportMode) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cfg = NetworkConfig {
        mode,
        bridge_lines: Vec::new(),
        ..NetworkConfig::default()
    };
    let (tx, _rx) = tokio::sync::mpsc::channel(4);
    let transport = tokio::time::timeout(
        Duration::from_secs(300),
        SubrosaTransport::start(
            &dir.path().join("state"),
            &dir.path().join("cache"),
            &cfg,
            "subrosa-builtin",
            tx,
        ),
    )
    .await
    .map_err(|_| SubrosaError::Transport("bootstrap over built-in bridges timed out".into()))??;
    drop(transport);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "live Tor network E2E"]
async fn test_bootstrap_over_builtin_snowflake() -> Result<()> {
    bootstrap_over_builtin_bridges(TransportMode::BridgeSnowflake).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "live Tor network E2E"]
async fn test_bootstrap_over_builtin_obfs4() -> Result<()> {
    bootstrap_over_builtin_bridges(TransportMode::BridgeObfs4).await
}
