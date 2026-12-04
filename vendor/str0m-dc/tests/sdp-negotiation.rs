//! fileOS fork: upstream's `sdp-negotiation.rs` has 30 tests. 19 are about
//! media (codecs, payload types, directions, extensions, stopping media) and
//! are not here. Of the 11 SNAP tests, two are here: with SNAP off on both
//! sides (as the fork always is), and an offer from a peer with SNAP, with
//! a good and a broken `a=sctp-init`. The other SNAP tests need SNAP on the
//! answerer or a renegotiation with media.

use std::net::Ipv4Addr;
use std::time::Instant;

mod common;
use common::TestRtc;
use common::init_log;
use common::progress;
use str0m::Rtc;
use str0m::change::SdpOffer;
use str0m::{Event, RtcError};
use tracing::info_span;

/// The value of the `a=sctp-init:` attribute in an SDP string.
fn extract_sctp_init(sdp: &str) -> Option<String> {
    sdp.lines()
        .find(|l| l.starts_with("a=sctp-init:"))
        .map(|l| l.trim_start_matches("a=sctp-init:").to_string())
}

/// fileOS fork: puts `a=sctp-init:<value>` after `a=sctp-port`, as a peer with
/// SNAP would.
fn add_sctp_init(sdp: &str, value: &str) -> String {
    let mut result = String::with_capacity(sdp.len() + 64);
    for line in sdp.split("\r\n") {
        if line.is_empty() {
            continue;
        }
        result.push_str(line);
        result.push_str("\r\n");
        if line.starts_with("a=sctp-port:") {
            result.push_str(&format!("a=sctp-init:{value}\r\n"));
        }
    }
    result
}

/// Neither side enables SNAP - SDP must NOT contain `a=sctp-init`, and the
/// normal SCTP 4-way handshake is used instead.
#[test]
fn snap_sdp_neither_enabled() -> Result<(), RtcError> {
    init_log();

    let now = Instant::now();
    let mut l = TestRtc::new_with_rtc(info_span!("L"), Rtc::builder().build(now));
    let mut r = TestRtc::new_with_rtc(info_span!("R"), Rtc::builder().build(now));

    l.add_host_candidate((Ipv4Addr::new(1, 1, 1, 1), 1000).into());
    r.add_host_candidate((Ipv4Addr::new(2, 2, 2, 2), 2000).into());

    let mut change = l.sdp_api();
    let cid = change.add_channel("no-snap".into());
    let (offer, pending) = change.apply().unwrap();

    let offer_sdp = offer.to_sdp_string();
    assert!(
        extract_sctp_init(&offer_sdp).is_none(),
        "Offer must NOT contain a=sctp-init when SNAP is disabled"
    );

    let answer = r.rtc.sdp_api().accept_offer(offer)?;
    let answer_sdp = answer.to_sdp_string();
    assert!(
        extract_sctp_init(&answer_sdp).is_none(),
        "Answer must NOT contain a=sctp-init when SNAP is disabled"
    );

    l.rtc.sdp_api().accept_answer(pending, answer)?;

    // Normal handshake should still work.
    for _ in 0..1000 {
        if l.is_connected() && r.is_connected() {
            break;
        }
        progress(&mut l, &mut r)?;
    }

    l.channel(cid)
        .unwrap()
        .write(false, b"no-snap-msg")
        .unwrap();

    for _ in 0..200 {
        progress(&mut l, &mut r)?;
    }

    let received = r
        .events
        .iter()
        .any(|(_, e)| matches!(e, Event::ChannelData(data) if data.data == b"no-snap-msg"));
    assert!(received, "Data channel must work without SNAP");

    Ok(())
}

/// Only the offerer enables SNAP. The answerer should reciprocate by including
/// `a=sctp-init` in its answer (per the draft, an endpoint that receives
/// `a=sctp-init` should respond with one).
///
/// fileOS fork: the fork has no SNAP. The `a=sctp-init` of a peer that has
/// it (upstream str0m) is put into the offer as text, also a broken one (as
/// in upstream's `snap_sdp_malformed_base64_ignored`). The fork must answer
/// with no `a=sctp-init`, and the normal SCTP handshake must work.
#[test]
fn snap_sdp_offerer_only_enabled() -> Result<(), RtcError> {
    init_log();

    for sctp_init in ["AQAAVMPQ8yYAAgAA//8AAP//AAEj", "!!!not-valid-base64!!!"] {
        let now = Instant::now();
        let mut l = TestRtc::new_with_rtc(info_span!("L"), Rtc::builder().build(now));
        let mut r = TestRtc::new_with_rtc(info_span!("R"), Rtc::builder().build(now));

        l.add_host_candidate((Ipv4Addr::new(1, 1, 1, 1), 1000).into());
        r.add_host_candidate((Ipv4Addr::new(2, 2, 2, 2), 2000).into());

        let mut change = l.sdp_api();
        let cid = change.add_channel("snap-offerer-only".into());
        let (offer, pending) = change.apply().unwrap();

        let offer_sdp = add_sctp_init(&offer.to_sdp_string(), sctp_init);
        assert!(
            extract_sctp_init(&offer_sdp).is_some(),
            "Offer must contain a=sctp-init"
        );
        let offer = SdpOffer::from_sdp_string(&offer_sdp).unwrap();

        let answer = r.rtc.sdp_api().accept_offer(offer)?;
        let answer_sdp = answer.to_sdp_string();
        assert!(
            extract_sctp_init(&answer_sdp).is_none(),
            "The fork must not answer with a=sctp-init"
        );

        l.rtc.sdp_api().accept_answer(pending, answer)?;

        // Drive to connected and verify data channel works.
        for _ in 0..1000 {
            if l.is_connected() && r.is_connected() {
                break;
            }
            progress(&mut l, &mut r)?;
        }

        l.channel(cid)
            .unwrap()
            .write(false, b"offerer-snap")
            .unwrap();

        for _ in 0..200 {
            progress(&mut l, &mut r)?;
        }

        let received = r
            .events
            .iter()
            .any(|(_, e)| matches!(e, Event::ChannelData(data) if data.data == b"offerer-snap"));
        assert!(received, "Data channel must work with offerer-only SNAP");
    }

    Ok(())
}
