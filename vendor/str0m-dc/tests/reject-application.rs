//! fileOS fork: upstream makes its offer with a video m-line and a data
//! channel, with SNAP on. The fork can not add media and has no SNAP, so the
//! video m-line is put into the fork's offer as text (as a browser would send
//! it), and there is no `a=sctp-init`. The fork refuses the video line too, so
//! the answer's BUNDLE group is empty, where upstream's has the video mid.
//! `r.rtc.media(..)` is not in the fork, so that check is gone.

use std::net::Ipv4Addr;

use str0m::RtcError;
use str0m::change::SdpOffer;

mod common;
use common::{Peer, TestRtc, init_log};

fn mid_for_section(sdp: &str, section: &str) -> String {
    let mut after = false;
    for line in sdp.lines() {
        if line.starts_with(section) {
            after = true;
            continue;
        }
        if after {
            if let Some(mid) = line.strip_prefix("a=mid:") {
                return mid.to_string();
            }
            if line.starts_with('m') {
                break;
            }
        }
    }
    panic!("no mid after {section} in:\n{sdp}");
}

/// fileOS fork: puts a video m-line (mid `vid`) before the data channel line,
/// in the BUNDLE group too.
fn add_video(sdp: &str) -> String {
    let at = sdp.find("m=application").expect("data channel line");
    let (session, app) = sdp.split_at(at);
    let app_mid = mid_for_section(sdp, "m=application");
    let transport: Vec<&str> = app
        .lines()
        .filter(|l| {
            ["a=ice-ufrag:", "a=ice-pwd:", "a=fingerprint:", "a=setup:"]
                .iter()
                .any(|p| l.starts_with(p))
        })
        .collect();
    let mut video = vec!["m=video 9 UDP/TLS/RTP/SAVPF 96", "c=IN IP4 0.0.0.0"];
    video.extend(transport);
    video.extend([
        "a=mid:vid",
        "a=sendrecv",
        "a=rtcp-mux",
        "a=rtpmap:96 VP8/90000",
        "",
    ]);
    let video = video.join("\r\n");
    let session = session.replace(
        &format!("a=group:BUNDLE {app_mid}"),
        &format!("a=group:BUNDLE vid {app_mid}"),
    );
    format!("{session}{video}{app}")
}

/// An offer with a rejected `m=application` (port 0, mid out of BUNDLE)
/// must be answered the same way and must not start SCTP.
#[test]
fn rejected_application_in_offer_stays_rejected() -> Result<(), RtcError> {
    init_log();

    let mut l = TestRtc::new(Peer::Left);
    let mut r = TestRtc::new(Peer::Right);

    l.add_host_candidate((Ipv4Addr::new(1, 1, 1, 1), 1000).into());
    r.add_host_candidate((Ipv4Addr::new(2, 2, 2, 2), 2000).into());

    let mut change = l.sdp_api();
    change.add_channel("dc".into());
    let (offer, _pending) = change.apply().unwrap();

    let enabled_offer = add_video(&offer.to_sdp_string());
    let mut offer_sdp = enabled_offer.clone();
    let video_mid = mid_for_section(&offer_sdp, "m=video");
    let app_mid = mid_for_section(&offer_sdp, "m=application");

    offer_sdp = offer_sdp.replace(
        &format!("a=group:BUNDLE {video_mid} {app_mid}"),
        &format!("a=group:BUNDLE {video_mid}"),
    );
    offer_sdp = offer_sdp.replace("m=application 9 ", "m=application 0 ");

    for offer_sdp in [&offer_sdp, &offer_sdp, &enabled_offer] {
        let offer = SdpOffer::from_sdp_string(offer_sdp).unwrap();
        let answer = r.rtc.sdp_api().accept_offer(offer)?;
        let answer_sdp = answer.to_sdp_string();
        let sections: Vec<_> = answer_sdp
            .lines()
            .filter(|line| line.starts_with("m="))
            .collect();

        assert_eq!(sections.len(), 2);
        assert!(sections[0].starts_with("m=video "));
        assert!(sections[1].starts_with("m=application 0 "));
        assert_eq!(mid_for_section(&answer_sdp, "m=application"), app_mid);
        // fileOS fork: the fork refuses the video line too, so the group is
        // empty. Upstream checks for `a=group:BUNDLE {video_mid}`.
        let bundle = answer_sdp
            .lines()
            .find(|line| line.starts_with("a=group:BUNDLE"))
            .expect("BUNDLE group");
        assert!(!bundle.contains(&app_mid), "{answer_sdp}");
        assert!(!answer_sdp.contains("a=sctp-init:"));
    }

    let new_app = enabled_offer.replace(&app_mid, "other_app");
    let offer = SdpOffer::from_sdp_string(&new_app).unwrap();
    let result = r.rtc.sdp_api().accept_offer(offer);
    assert!(matches!(result, Err(RtcError::RemoteSdp(_))));

    let mut change = r.rtc.sdp_api();
    change.add_channel("still disabled".into());
    assert!(change.apply().is_none());

    Ok(())
}
