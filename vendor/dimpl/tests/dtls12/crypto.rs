//! DTLS 1.2 cipher suite tests (all supported suites).
//!
//! fileOS fork: upstream runs every suite against OpenSSL, in both roles.
//! OpenSSL is not allowed in fileOS (openssl-sys is banned), so the fork runs
//! every suite between two dimpl ends on the ring provider instead. Real
//! peers (browsers) are checked by the fileOS browser tests.

use std::sync::Arc;
use std::time::Instant;

use dimpl::crypto::Dtls12CipherSuite;
use dimpl::{Config, Dtls, Output};

const NAMED_GROUP_X25519: u16 = 0x001D;

fn read_u24(bytes: &[u8]) -> usize {
    ((bytes[0] as usize) << 16) | ((bytes[1] as usize) << 8) | (bytes[2] as usize)
}

fn find_server_key_exchange_group(packet: &[u8]) -> Option<u16> {
    let mut rec_offset = 0usize;
    while rec_offset + 13 <= packet.len() {
        let content_type = packet[rec_offset];
        let rec_len =
            u16::from_be_bytes([packet[rec_offset + 11], packet[rec_offset + 12]]) as usize;
        let rec_start = rec_offset + 13;
        let rec_end = rec_start + rec_len;
        if rec_end > packet.len() {
            return None;
        }

        // Handshake records only (22)
        if content_type == 22 {
            let mut hs_offset = rec_start;
            while hs_offset + 12 <= rec_end {
                let hs_type = packet[hs_offset];
                let _hs_len = read_u24(&packet[hs_offset + 1..hs_offset + 4]);
                let frag_offset = read_u24(&packet[hs_offset + 6..hs_offset + 9]);
                let frag_len = read_u24(&packet[hs_offset + 9..hs_offset + 12]);
                let body_start = hs_offset + 12;
                let body_end = body_start + frag_len;
                if body_end > rec_end {
                    break;
                }

                // ServerKeyExchange (12), first fragment, ECDHE params:
                // curve_type(1) + named_group(2) + pubkey_len(1) + pubkey + signature...
                if hs_type == 12 && frag_offset == 0 && frag_len >= 4 && packet[body_start] == 3 {
                    let group =
                        u16::from_be_bytes([packet[body_start + 1], packet[body_start + 2]]);
                    return Some(group);
                }

                if frag_len == 0 {
                    break;
                }
                hs_offset = body_end;
            }
        }

        rec_offset = rec_end;
    }
    None
}

#[test]
fn dtls12_all_cipher_suites() {
    let _ = env_logger::try_init();

    // Loop over all supported cipher suites and ensure we can connect
    // Skip PSK suites — they require PSK config, not certificate-based interop
    let provider = Config::default().crypto_provider().clone();
    let mut tested = 0;
    for &suite in Dtls12CipherSuite::all().iter().filter(|s| !s.is_psk()) {
        if !provider.cipher_suites.iter().any(|cs| cs.suite() == suite) {
            continue;
        }
        eprintln!("Testing suite (dimpl client ↔️ dimpl server): {:?}", suite);
        run_dimpl_client_vs_dimpl_server_for_suite(suite);
        tested += 1;
    }
    // ECDHE_ECDSA with AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305.
    assert_eq!(
        tested, 3,
        "every certificate suite of the provider is tested"
    );
}

fn config_for_suite(suite: Dtls12CipherSuite) -> Arc<Config> {
    let mut provider = Config::default().crypto_provider().clone();
    let selected = provider
        .cipher_suites
        .iter()
        .copied()
        .find(|cs| cs.suite() == suite)
        .unwrap_or_else(|| panic!("Suite {:?} not found in provider", suite));

    // Leak a tiny fixed-size slice so it can satisfy the provider's 'static requirement.
    let suites = Box::leak(Box::new([selected]));
    provider.cipher_suites = suites;

    Arc::new(
        Config::builder()
            .with_crypto_provider(provider)
            .build()
            .expect("build config for single suite"),
    )
}

fn run_dimpl_client_vs_dimpl_server_for_suite(suite: Dtls12CipherSuite) {
    let client_cert =
        dimpl::certificate::generate_self_signed_certificate().expect("client certificate");
    let server_cert =
        dimpl::certificate::generate_self_signed_certificate().expect("server certificate");

    let now = Instant::now();
    let mut client = Dtls::new_12(config_for_suite(suite), client_cert, now);
    client.set_active(true);
    let mut server = Dtls::new_12(config_for_suite(suite), server_cert, now);
    server.set_active(false);

    let mut client_connected = false;
    let mut server_connected = false;
    let mut server_kx_group = None;
    let mut client_received = Vec::new();
    let mut server_received = Vec::new();

    let mut out_buf = vec![0u8; 2048];
    for _ in 0..60 {
        client.handle_timeout(Instant::now()).unwrap();
        server.handle_timeout(Instant::now()).unwrap();

        let mut to_server = Vec::new();
        loop {
            match client.poll_output(&mut out_buf) {
                Output::Packet(data) => to_server.push(data.to_vec()),
                Output::Connected => {
                    client_connected = true;
                    client
                        .send_application_data(b"ping")
                        .expect("client sends data");
                }
                Output::ApplicationData(data) => client_received.extend_from_slice(data),
                Output::Timeout(_) => break,
                _ => {}
            }
        }
        for data in &to_server {
            server
                .handle_packet(data)
                .expect("Server failed to handle client packet");
        }

        let mut to_client = Vec::new();
        loop {
            match server.poll_output(&mut out_buf) {
                Output::Packet(data) => {
                    if server_kx_group.is_none() {
                        server_kx_group = find_server_key_exchange_group(data);
                    }
                    to_client.push(data.to_vec());
                }
                Output::Connected => {
                    server_connected = true;
                    server
                        .send_application_data(b"pong")
                        .expect("server sends data");
                }
                Output::ApplicationData(data) => server_received.extend_from_slice(data),
                Output::Timeout(_) => break,
                _ => {}
            }
        }
        for data in &to_client {
            client
                .handle_packet(data)
                .expect("Client failed to handle server packet");
        }

        if client_connected
            && server_connected
            && client_received == b"pong"
            && server_received == b"ping"
        {
            break;
        }
    }

    assert!(
        client_connected,
        "Client should connect for suite {:?}",
        suite
    );
    assert!(
        server_connected,
        "Server should connect for suite {:?}",
        suite
    );
    assert_eq!(server_received, b"ping", "data to the server ({suite:?})");
    assert_eq!(client_received, b"pong", "data to the client ({suite:?})");
    assert_eq!(
        server_kx_group,
        Some(NAMED_GROUP_X25519),
        "dimpl server should negotiate X25519 for suite {:?}",
        suite
    );
}
