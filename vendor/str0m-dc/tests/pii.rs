//! If this test fails, it indicates that an IP address or other personally
//! identifiable information (PII) was logged. Ensure that sensitive values
//! checked by this test are wrapped using the `Pii` wrapper.
//! Run this test with:
//! ```shell
//! cargo test --test pii --features pii
//! ```
//!
//! fileOS fork: upstream sends RTP after the connection; the fork opens a
//! data channel and sends on it. Upstream finds addresses with the `regex`
//! crate; the fork looks for them by hand, so it needs no new dependency.

mod common;
#[cfg(feature = "pii")]
mod pii_log_redaction {
    use common::{connect_l_r, progress};
    use std::sync::Once;
    use std::time::Duration;

    use str0m::channel::ChannelConfig;
    use str0m::{Event, RtcError};

    use super::*;
    use tracing::{Event as TracingEvent, Subscriber};
    use tracing_subscriber::prelude::*;
    use tracing_subscriber::{Layer, Registry, layer::Context};

    static INIT: Once = Once::new();

    /// Splits `msg` into runs of characters that can be in an IP address.
    /// A run must not touch a letter, digit or `_` on either side.
    fn runs(msg: &str, part: impl Fn(char) -> bool) -> Vec<&str> {
        let mut out = vec![];
        let mut start = None;
        let chars: Vec<(usize, char)> = msg.char_indices().collect();
        for (n, &(i, c)) in chars.iter().enumerate() {
            if part(c) {
                if start.is_none() {
                    let before = n.checked_sub(1).map(|p| chars[p].1);
                    let word = before.is_some_and(|b| b.is_alphanumeric() || b == '_');
                    start = Some((i, word));
                }
                continue;
            }
            if let Some((s, word)) = start.take() {
                let after_word = c.is_alphanumeric() || c == '_';
                if !word && !after_word {
                    out.push(&msg[s..i]);
                }
            }
        }
        if let Some((s, false)) = start {
            out.push(&msg[s..]);
        }
        out
    }

    /// Four groups of one to three digits, joined by dots.
    fn has_ipv4(msg: &str) -> bool {
        runs(msg, |c| c.is_ascii_digit() || c == '.')
            .iter()
            .any(|r| {
                r.split('.')
                    .collect::<Vec<_>>()
                    .windows(4)
                    .any(|w| w.iter().all(|g| (1..=3).contains(&g.len())))
            })
    }

    /// Three to eight groups of at most four hex digits, joined by colons,
    /// with at least one digit.
    fn has_ipv6(msg: &str) -> bool {
        runs(msg, |c| c.is_ascii_hexdigit() || c == ':')
            .iter()
            .any(|r| {
                let groups: Vec<_> = r.split(':').collect();
                (3..=8).contains(&groups.len())
                    && groups.iter().all(|g| g.len() <= 4)
                    && groups.iter().any(|g| !g.is_empty())
            })
    }

    #[test]
    fn ip_matchers() {
        assert!(has_ipv4("from 1.1.1.1:1000"));
        assert!(has_ipv4("192.168.10.200"));
        assert!(!has_ipv4("version 0.26.0"));
        assert!(has_ipv6("addr [fe80::1]:5000"));
        assert!(has_ipv6("2001:db8:0:0:0:0:2:1"));
        assert!(!has_ipv6("str0m::rtc"));
        assert!(!has_ipv6("Foo { a: 1 }"));
    }

    struct AssertNoIpLayer;

    impl<S: Subscriber> Layer<S> for AssertNoIpLayer {
        fn on_event(&self, event: &TracingEvent<'_>, _ctx: Context<'_, S>) {
            let mut visitor = StringVisitor::default();
            event.record(&mut visitor);
            let msg = visitor.0;
            if has_ipv4(&msg) {
                panic!("IPv4 address found in log: {}", msg);
            }
            if has_ipv6(&msg) {
                panic!("IPv6 address found in log: {}", msg);
            }
        }
    }

    #[derive(Default)]
    struct StringVisitor(String);
    impl tracing::field::Visit for StringVisitor {
        fn record_debug(&mut self, _field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            use std::fmt::Write;
            let _ = write!(&mut self.0, "{:?}", value);
        }
        fn record_str(&mut self, _field: &tracing::field::Field, value: &str) {
            self.0.push_str(value);
        }
    }

    fn install_assert_no_ip_layer() {
        INIT.call_once(|| {
            let layer = AssertNoIpLayer.with_filter(tracing_subscriber::filter::LevelFilter::DEBUG);
            let subscriber = Registry::default().with(layer);
            tracing::subscriber::set_global_default(subscriber).expect("set global subscriber");
        });
    }

    #[test]
    fn pii_test() -> Result<(), RtcError> {
        install_assert_no_ip_layer();

        let (mut l, mut r) = connect_l_r();

        let max = l.last.max(r.last);
        l.last = max;
        r.last = max;

        let cid = l.direct_api().create_data_channel(ChannelConfig {
            label: "pii".into(),
            ..Default::default()
        });

        let mut sent = 0;
        loop {
            if sent < 3 {
                if let Some(mut chan) = l.channel(cid) {
                    chan.write(true, &[sent as u8; 4]).expect("to write");
                    sent += 1;
                }
            }

            progress(&mut l, &mut r)?;

            if l.duration() > Duration::from_secs(10) {
                break;
            }
        }

        let data = r
            .events
            .iter()
            .filter(|(_, e)| matches!(e, Event::ChannelData(_)))
            .count();

        assert_eq!(data, 3);

        Ok(())
    }
}
