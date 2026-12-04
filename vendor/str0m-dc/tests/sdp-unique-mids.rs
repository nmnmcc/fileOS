//! fileOS fork: upstream has 5 tests here. Four need an offer or answer that
//! the fork makes with media, so they are left out. `offer_with_duplicate_mids_is_rejected`
//! is here: the audio m-line of the offer is put in as text (as a browser
//! would send it), and `r.rtc.media(..)` is not checked (the fork has no
//! media).

use str0m::RtcError;
use str0m::change::SdpOffer;
use str0m::error::SdpError;

mod common;
use common::{Peer, TestRtc, init_log};

fn share_first_mid(sdp: &str) -> (String, String) {
    let mids: Vec<&str> = sdp
        .lines()
        .filter_map(|l| l.strip_prefix("a=mid:"))
        .map(str::trim)
        .collect();
    assert_eq!(mids.len(), 2);
    let shared = sdp
        .replace(&format!("a=mid:{}", mids[1]), &format!("a=mid:{}", mids[0]))
        .replace(
            &format!("a=group:BUNDLE {} {}", mids[0], mids[1]),
            &format!("a=group:BUNDLE {} {}", mids[0], mids[0]),
        );
    (shared, mids[0].to_string())
}

fn assert_inconsistent_mid<T: std::fmt::Debug>(result: Result<T, RtcError>, mid: &str) {
    let Err(RtcError::Sdp(SdpError::Inconsistent(message))) = result else {
        panic!("SDP with a duplicate mid must be rejected: {result:?}");
    };
    assert_eq!(
        message,
        format!("Mid {mid} is used by more than one m-line")
    );
}

/// fileOS fork: puts an audio m-line (mid `aud`) before the data channel
/// line, in the BUNDLE group too.
fn add_audio(sdp: &str) -> String {
    let at = sdp.find("m=application").expect("data channel line");
    let (session, app) = sdp.split_at(at);
    let app_mid = app
        .lines()
        .find_map(|l| l.strip_prefix("a=mid:"))
        .expect("data channel mid");
    let transport: Vec<&str> = app
        .lines()
        .filter(|l| {
            ["a=ice-ufrag:", "a=ice-pwd:", "a=fingerprint:", "a=setup:"]
                .iter()
                .any(|p| l.starts_with(p))
        })
        .collect();
    let mut audio = vec!["m=audio 9 UDP/TLS/RTP/SAVPF 111", "c=IN IP4 0.0.0.0"];
    audio.extend(transport);
    audio.extend([
        "a=mid:aud",
        "a=sendrecv",
        "a=rtcp-mux",
        "a=rtpmap:111 opus/48000/2",
        "",
    ]);
    let audio = audio.join("\r\n");
    let session = session.replace(
        &format!("a=group:BUNDLE {app_mid}"),
        &format!("a=group:BUNDLE aud {app_mid}"),
    );
    format!("{session}{audio}{app}")
}

#[test]
pub fn offer_with_duplicate_mids_is_rejected() {
    init_log();

    let mut l = TestRtc::new(Peer::Left);
    let mut r = TestRtc::new(Peer::Right);

    let mut change = l.rtc.sdp_api();
    change.add_channel("data".into());
    let (offer, _pending) = change.apply().unwrap();

    let (sdp, mid) = share_first_mid(&add_audio(&offer.to_sdp_string()));
    let offer = SdpOffer::from_sdp_string(&sdp).unwrap();

    assert_inconsistent_mid(r.rtc.sdp_api().accept_offer(offer), &mid);
}
