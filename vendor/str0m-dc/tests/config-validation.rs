//! Tests for configuration edge cases and validation.
//!
//! fileOS fork: only the tests that do not use media are here:
//! `config_fingerprint_verification_disabled` and
//! `config_clone_multiple_instances`. The others test media settings
//! (reordering, raw packets, stats, RTCP report intervals, send buffers) that
//! the fork does not have.

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use str0m::{RtcConfig, RtcError};
use tracing::info_span;

mod common;
use common::{TestRtc, init_log, progress};

/// Test set_fingerprint_verification(false) allows connection with wrong fingerprint.
#[test]
fn config_fingerprint_verification_disabled() -> Result<(), RtcError> {
    init_log();

    use str0m::Candidate;
    use str0m::crypto::Fingerprint;

    // Create RTCs with fingerprint verification DISABLED
    let rtc_l = RtcConfig::new()
        .set_fingerprint_verification(false)
        .build(Instant::now());

    let rtc_r = RtcConfig::new()
        .set_fingerprint_verification(false)
        .build(Instant::now());

    let mut l = TestRtc::new_with_rtc(info_span!("L"), rtc_l);
    let mut r = TestRtc::new_with_rtc(info_span!("R"), rtc_r);

    // Set up candidates
    let host1 = Candidate::host((Ipv4Addr::new(1, 1, 1, 1), 1000).into(), "udp").unwrap();
    let host2 = Candidate::host((Ipv4Addr::new(2, 2, 2, 2), 2000).into(), "udp").unwrap();
    l.add_local_candidate(host1.clone()).unwrap();
    l.add_remote_candidate(host2.clone());
    r.add_local_candidate(host2).unwrap();
    r.add_remote_candidate(host1);

    // Create CORRUPTED fingerprints (all zeros - definitely wrong)
    let corrupted_fingerprint = Fingerprint {
        hash_func: "sha-256".to_string(),
        bytes: vec![0u8; 32], // Wrong fingerprint!
    };

    // Set the WRONG fingerprints as remote (this would fail with verification enabled)
    l.direct_api()
        .set_remote_fingerprint(corrupted_fingerprint.clone());
    r.direct_api().set_remote_fingerprint(corrupted_fingerprint);

    // Exchange ICE credentials
    let creds_l = l.direct_api().local_ice_credentials();
    let creds_r = r.direct_api().local_ice_credentials();
    l.direct_api().set_remote_ice_credentials(creds_r);
    r.direct_api().set_remote_ice_credentials(creds_l);

    l.direct_api().set_ice_controlling(true);
    r.direct_api().set_ice_controlling(false);

    // Start DTLS - this should succeed despite wrong fingerprints
    // because verification is disabled
    l.direct_api().start_dtls(true).unwrap();
    r.direct_api().start_dtls(false).unwrap();

    l.direct_api().start_sctp(true).unwrap();
    r.direct_api().start_sctp(false).unwrap();

    // Connection should succeed despite corrupted fingerprints
    loop {
        if l.is_connected() && r.is_connected() {
            break;
        }
        if l.duration() > Duration::from_secs(5) {
            panic!("Failed to connect - fingerprint verification should be disabled");
        }
        progress(&mut l, &mut r)?;
    }

    // Verify we actually connected
    assert!(l.is_connected(), "L should be connected");
    assert!(r.is_connected(), "R should be connected");

    Ok(())
}

/// Test that RtcConfig can be cloned and used for multiple instances.
#[test]
fn config_clone_multiple_instances() -> Result<(), RtcError> {
    init_log();

    // Create a config with custom settings (not ice_lite since both can't be ice_lite)
    // fileOS fork: data channel settings; the fork has no media reordering settings.
    let config = RtcConfig::new()
        .set_sctp_max_buffered_amount(64 * 1024)
        .set_sctp_receive_window(1024 * 1024);

    // Clone the config and create multiple instances
    let rtc1 = config.clone().build(Instant::now());
    let rtc2 = config.build(Instant::now());

    let mut l = TestRtc::new_with_rtc(info_span!("L"), rtc1);
    let mut r = TestRtc::new_with_rtc(info_span!("R"), rtc2);

    l.add_host_candidate((Ipv4Addr::new(1, 1, 1, 1), 1000).into());
    r.add_host_candidate((Ipv4Addr::new(2, 2, 2, 2), 2000).into());

    let (offer, pending) = l.span.in_scope(|| {
        let mut change = l.rtc.sdp_api();
        let _ = change.add_channel("test".into());
        change.apply().unwrap()
    });

    let answer = r.span.in_scope(|| r.rtc.sdp_api().accept_offer(offer))?;
    l.span
        .in_scope(|| l.rtc.sdp_api().accept_answer(pending, answer))?;

    loop {
        if l.is_connected() && r.is_connected() {
            break;
        }
        if l.duration() > Duration::from_secs(5) {
            panic!("Failed to connect with cloned config");
        }
        progress(&mut l, &mut r)?;
    }

    Ok(())
}
