use std::fmt;
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::Rtc;
use crate::config::DtlsCert;
use crate::crypto::dtls::DtlsVersion;
use crate::ice::{IceCreds, LocalPreference};
use crate::io::DATAGRAM_MTU_TARGET;
use crate::io::DATAGRAM_MTU_TARGET_MAX;
use crate::io::DATAGRAM_MTU_TARGET_MIN;
use crate::io::DATAGRAM_MTU_WARN;
use crate::sctp::ChannelPriority;
use crate::sctp::SctpCongestion;

/// Customized config for creating an [`Rtc`] instance.
///
/// ```
/// use std::time::Instant;
/// use str0m::RtcConfig;
///
/// let rtc = RtcConfig::new()
///     .set_ice_lite(true)
///     .build(Instant::now());
/// ```
///
/// Configs implement [`Clone`] to help create multiple `Rtc` instances.
#[derive(Debug, Clone)]
pub struct RtcConfig {
    pub(crate) local_ice_credentials: Option<IceCreds>,
    pub(crate) dtls_cert: Option<DtlsCert>,
    pub(crate) fingerprint_verification: bool,
    pub(crate) ice_lite: bool,
    pub(crate) ice_local_preference: Option<IceLocalPreference>,
    pub(crate) initial_stun_rto: Option<Duration>,
    pub(crate) max_stun_rto: Option<Duration>,
    pub(crate) max_stun_retransmits: Option<usize>,
    pub(crate) sctp_max_buffered_amount: usize,
    pub(crate) sctp_max_message_size: u32,
    pub(crate) sctp_receive_window: usize,
    pub(crate) sctp_max_retransmissions: Option<u32>,
    pub(crate) sctp_max_init_retransmits: Option<u32>,
    pub(crate) channel_priority: Option<Arc<dyn ChannelPriority>>,
    pub(crate) sctp_congestion: Option<SctpCongestion>,
    pub(crate) sctp_zero_checksum: bool,
    pub(crate) dtls_version: DtlsVersion,
    pub(crate) dtls_rng_seed: Option<u64>,
    pub(crate) dtls_server_cookie: bool,
    pub(crate) mtu: RangeInclusive<usize>,
}

impl RtcConfig {
    /// Creates a new default config.
    pub fn new() -> Self {
        RtcConfig::default()
    }

    /// Get the local ICE credentials, if set.
    ///
    /// If not specified, local credentials will be randomly generated when
    /// building the [`Rtc`] instance.
    pub fn local_ice_credentials(&self) -> &Option<IceCreds> {
        &self.local_ice_credentials
    }

    /// Explicitly sets local ICE credentials.
    pub fn set_local_ice_credentials(mut self, local_ice_credentials: IceCreds) -> Self {
        self.local_ice_credentials = Some(local_ice_credentials);
        self
    }

    /// Returns the configured DTLS certificate, if set.
    ///
    /// If not set, a certificate will be generated automatically.
    pub fn dtls_cert(&self) -> Option<&DtlsCert> {
        self.dtls_cert.as_ref()
    }

    /// Set a pregenerated DTLS certificate.
    ///
    /// If not set, a new random certificate is made for each [`Rtc`]. fileOS keeps one
    /// certificate in node state, because the node key signs its fingerprint.
    ///
    /// ```
    /// # use str0m::RtcConfig;
    /// # use str0m::crypto;
    ///
    /// let cert = crypto::generate_certificate().unwrap();
    /// let rtc_config = RtcConfig::default()
    ///     .set_dtls_cert(cert);
    /// ```
    pub fn set_dtls_cert(mut self, cert: DtlsCert) -> Self {
        self.dtls_cert = Some(cert);
        self
    }

    /// Toggle ice lite. Ice lite is a mode for WebRTC servers with public IP address.
    /// An [`Rtc`] instance in ice lite mode will not make STUN binding requests, but only
    /// answer to requests from the remote peer.
    ///
    /// See [ICE RFC][1]
    ///
    /// [1]: https://www.rfc-editor.org/rfc/rfc8445#page-13
    pub fn set_ice_lite(mut self, enabled: bool) -> Self {
        self.ice_lite = enabled;
        self
    }

    /// Set the policy that calculates local ICE candidate preference.
    ///
    /// The policy returns a value in `0..=65535` when a local candidate is added.
    /// A higher value gives a candidate higher priority among candidates of the
    /// same type. Candidate type preference takes precedence over this value
    /// ([RFC 8445 §5.1.2][1]).
    ///
    /// ICE uses pair priority to order connectivity checks. It ranks pairs
    /// first by the lower of their local and remote candidate priorities, then
    /// by the higher priority, with a final tie-break based on which agent is
    /// controlling ([RFC 8445 §6.1.2.3][2]). Giving a host candidate on a
    /// preferred interface a higher local preference raises the priority of
    /// pairs using that candidate. The remote candidate's priority also
    /// contributes to where each pair ranks.
    ///
    /// Existing candidates keep their priorities when the policy's state changes.
    ///
    /// Cloned configs share the same policy instance. By default, the ICE agent
    /// uses [`default_local_preference`](crate::ice::default_local_preference).
    ///
    /// ```
    /// use std::net::SocketAddr;
    /// use std::time::Instant;
    /// use str0m::{Candidate, Rtc};
    ///
    /// // This host has sockets bound on two interfaces. Prefer the first.
    /// let preferred: SocketAddr = "192.0.2.10:5000".parse().unwrap();
    /// let secondary: SocketAddr = "198.51.100.10:5000".parse().unwrap();
    ///
    /// let mut rtc = Rtc::builder()
    ///     .set_ice_local_preference(move |candidate: &Candidate, _| {
    ///         if candidate.addr().ip() == preferred.ip() {
    ///             65535
    ///         } else {
    ///             65534
    ///         }
    ///     })
    ///     .build(Instant::now());
    ///
    /// rtc.add_local_candidate(Candidate::host(preferred, "udp").unwrap());
    /// rtc.add_local_candidate(Candidate::host(secondary, "udp").unwrap());
    /// ```
    ///
    /// [1]: https://www.rfc-editor.org/rfc/rfc8445#section-5.1.2
    /// [2]: https://www.rfc-editor.org/rfc/rfc8445#section-6.1.2.3
    pub fn set_ice_local_preference(mut self, preference: impl LocalPreference) -> Self {
        self.ice_local_preference = Some(IceLocalPreference(Arc::new(preference)));
        self
    }

    /// Sets the initial STUN retransmission timeout (RTO).
    ///
    /// This is the initial wait time before a STUN request is retransmitted.
    /// The timeout will double with each retry, starting from this value.
    ///
    /// Defaults to 250ms.
    pub fn set_initial_stun_rto(&mut self, rto: Duration) {
        self.initial_stun_rto = Some(rto);
    }

    /// Sets the maximum STUN retransmission timeout for the ICE agent.
    ///
    /// This is the upper bound for how long to wait between retransmissions.
    /// It also controls how often successful bindings are checked.
    ///
    /// Defaults to 3000ms.
    pub fn set_max_stun_rto(&mut self, rto: Duration) {
        self.max_stun_rto = Some(rto);
    }

    /// Sets the maximum number of retransmits for STUN messages.
    ///
    /// Defaults to 9.
    pub fn set_max_stun_retransmits(&mut self, num: usize) {
        self.max_stun_retransmits = Some(num);
    }

    /// Get fingerprint verification mode.
    ///
    /// ```
    /// # use str0m::Rtc;
    /// let config = Rtc::builder();
    ///
    /// // Defaults to true.
    /// assert!(config.fingerprint_verification());
    /// ```
    pub fn fingerprint_verification(&self) -> bool {
        self.fingerprint_verification
    }

    /// Toggle certificate fingerprint verification.
    ///
    /// By default the certificate fingerprint is verified.
    pub fn set_fingerprint_verification(mut self, enabled: bool) -> Self {
        self.fingerprint_verification = enabled;
        self
    }

    /// Tells whether ice lite is enabled.
    ///
    /// ```
    /// # use str0m::Rtc;
    /// let config = Rtc::builder();
    ///
    /// // Defaults to false.
    /// assert_eq!(config.ice_lite(), false);
    /// ```
    pub fn ice_lite(&self) -> bool {
        self.ice_lite
    }

    /// Sets how many bytes the data channels can buffer for sending, summed over all channels.
    ///
    /// [`Channel::write()`][crate::channel::Channel::write()] does not accept a message (returns
    /// `false`) that would take the total [buffered amount][crate::channel::Channel::buffered_amount()]
    /// above this limit. A message larger than the limit is never accepted.
    ///
    /// Written data counts as buffered until the remote peer acknowledges it, including after it
    /// has been sent. The limit therefore also caps the data in flight, and with it the data
    /// channel throughput at about this many bytes per round trip. The SCTP congestion window
    /// and the remote peer's advertised receive window can limit the data in flight further.
    ///
    /// Raising the limit helps a sender whose data rate times the round trip time exceeds it.
    /// Beyond what the network path holds, a higher limit only adds queueing delay, and accepted
    /// data is kept in memory until it is acknowledged.
    ///
    /// Defaults to 128 KiB.
    pub fn set_sctp_max_buffered_amount(mut self, bytes: usize) -> Self {
        self.sctp_max_buffered_amount = bytes;
        self
    }

    /// Returns how many bytes the data channels can buffer for sending.
    ///
    /// ```
    /// # use str0m::Rtc;
    /// let config = Rtc::builder();
    ///
    /// // Defaults to 128 KiB.
    /// assert_eq!(config.sctp_max_buffered_amount(), 128 * 1024);
    /// ```
    pub fn sctp_max_buffered_amount(&self) -> usize {
        self.sctp_max_buffered_amount
    }

    /// Sets the maximum data channel message size this peer can receive, in bytes.
    ///
    /// This limit is advertised in SDP as `a=max-message-size`. A larger message that
    /// arrives anyway is dropped, also with the direct API. It does not change the
    /// remote peer's receive limit or the local send buffer limit.
    ///
    /// The SCTP receive window (see [`Self::set_sctp_receive_window`]) is made at
    /// least 64 KiB larger than this limit, so one message at the limit always fits.
    ///
    /// A value of 0 advertises unlimited message size. Then the receive window is
    /// the real limit: a message larger than it can not arrive.
    ///
    /// Defaults to 256 KiB.
    pub fn set_sctp_max_message_size(mut self, bytes: u32) -> Self {
        self.sctp_max_message_size = bytes;
        self
    }

    /// Returns the maximum data channel message size this peer can receive, in bytes.
    ///
    /// ```
    /// # use str0m::RtcConfig;
    /// let config = RtcConfig::new().set_sctp_max_message_size(512 * 1024);
    /// assert_eq!(config.sctp_max_message_size(), 512 * 1024);
    /// ```
    pub fn sctp_max_message_size(&self) -> u32 {
        self.sctp_max_message_size
    }

    /// Sets the SCTP receive window: how many bytes of incoming messages SCTP holds
    /// before they are taken out with [`Rtc::poll_output`]. The peer sends no more than
    /// this ahead of what we have read. It is also the most memory one association
    /// uses for incoming data.
    ///
    /// fileOS fork: not in upstream str0m. Defaults to 5 MiB, as in dcsctp.
    pub fn set_sctp_receive_window(mut self, bytes: usize) -> Self {
        self.sctp_receive_window = bytes;
        self
    }

    /// Returns the SCTP receive window.
    pub fn sctp_receive_window(&self) -> usize {
        self.sctp_receive_window
    }

    /// Sets how many times SCTP sends a DATA chunk again (and how many heartbeats may go
    /// unanswered in a row) before it gives up and closes the association. Then
    /// [`Event::Closed`][crate::Event::Closed] comes. `None` is no limit: SCTP never gives up,
    /// and a dead line must be found some other way.
    ///
    /// fileOS fork: not in upstream str0m. Defaults to `None`, as upstream str0m.
    pub fn set_sctp_max_retransmissions(mut self, max: Option<u32>) -> Self {
        self.sctp_max_retransmissions = max;
        self
    }

    /// Returns the SCTP retransmission limit.
    pub fn sctp_max_retransmissions(&self) -> Option<u32> {
        self.sctp_max_retransmissions
    }

    /// Sets how many times SCTP sends its INIT or COOKIE ECHO again before it gives up on
    /// making the association (`Max.Init.Retransmits` of RFC 9260). `None` is no limit.
    ///
    /// fileOS fork: not in upstream str0m. Defaults to `None`, as upstream str0m.
    pub fn set_sctp_max_init_retransmits(mut self, max: Option<u32>) -> Self {
        self.sctp_max_init_retransmits = max;
        self
    }

    /// Returns the SCTP limit for sending INIT and COOKIE ECHO again.
    pub fn sctp_max_init_retransmits(&self) -> Option<u32> {
        self.sctp_max_init_retransmits
    }

    /// Sets the policy that gives each data channel its share of the line.
    ///
    /// SCTP sends from its streams with a weighted fair queue. The default,
    /// [`DcepPriority`][crate::config::DcepPriority], uses the priority of the channel
    /// config (for channels the peer opens, the priority in its DCEP message).
    ///
    /// fileOS fork: not in upstream str0m.
    pub fn set_channel_priority(mut self, policy: Arc<dyn ChannelPriority>) -> Self {
        self.channel_priority = Some(policy);
        self
    }

    /// Offers SCTP packets with no CRC32C checksum (RFC 9653), with DTLS as the
    /// other way to find damaged packets: DTLS already checks every record.
    ///
    /// SCTP leaves the checksum out only when the peer offers the same in its
    /// INIT or INIT ACK; with any other peer the checksum is there as before.
    /// Browsers do not offer it. A packet from the peer with a correct checksum
    /// is always taken.
    ///
    /// fileOS fork: not in upstream str0m. Defaults to off. fileOS turns it on
    /// for lines between nodes only.
    pub fn set_sctp_zero_checksum(mut self, enabled: bool) -> Self {
        self.sctp_zero_checksum = enabled;
        self
    }

    /// Makes the random values of DTLS come from `seed`.
    ///
    /// ONLY for simulations, where a seed must give the same run. Never for a real
    /// connection: DTLS keys must be hard to guess.
    ///
    /// fileOS fork: not in upstream str0m.
    #[doc(hidden)]
    pub fn dangerously_set_dtls_rng_seed(mut self, seed: u64) -> Self {
        self.dtls_rng_seed = Some(seed);
        self
    }

    /// Makes the DTLS server send a cookie (HelloVerifyRequest in DTLS 1.2,
    /// HelloRetryRequest in DTLS 1.3) and go on only when the client sends it
    /// back. It costs one round trip. The cookie goes once for each
    /// ClientHello that comes, never again by a timer (the client sends its
    /// ClientHello again when the cookie is lost), so a ClientHello from a
    /// false address does not make this end send there again and again.
    ///
    /// Defaults to off: ICE has checked the way back before DTLS starts. An
    /// ICE-lite end does not check it (it sends no checks of its own), so it
    /// may turn the cookie on; then
    /// [`DirectApi::dtls_cookie_returned`][crate::change::DirectApi::dtls_cookie_returned]
    /// says when the client got it.
    ///
    /// fileOS fork: not in upstream str0m.
    pub fn set_dtls_server_cookie(mut self, enabled: bool) -> Self {
        self.dtls_server_cookie = enabled;
        self
    }

    /// Says if the DTLS server sends a cookie.
    ///
    /// fileOS fork: not in upstream str0m.
    pub fn dtls_server_cookie(&self) -> bool {
        self.dtls_server_cookie
    }

    /// Set which DTLS version to use.
    ///
    /// Defaults to [`DtlsVersion::Dtls12`].
    pub fn set_dtls_version(mut self, version: DtlsVersion) -> Self {
        self.dtls_version = version;
        self
    }

    /// Get the configured DTLS version.
    pub fn dtls_version(&self) -> DtlsVersion {
        self.dtls_version
    }

    /// Set the MTU as a `target..=warn` inclusive range.
    ///
    /// * `*range.start()` is the **target** MTU: the size str0m aims for when
    ///   fragmenting outgoing packets. Must be within
    ///   `[DATAGRAM_MTU_TARGET_MIN, DATAGRAM_MTU_TARGET_MAX]`.
    /// * `*range.end()` is the **warn** threshold: packets whose length
    ///   exceeds the target trigger a warning.
    ///
    ///  Set as `target..=target` to warn packets bigger than target.
    ///  Set as `target..=usize::MAX` to disable warning.
    ///
    /// Defaults to `DATAGRAM_MTU_TARGET..=DATAGRAM_MTU_WARN`.
    pub fn set_mtu(mut self, range: RangeInclusive<usize>) -> Self {
        let (start, end) = (*range.start(), *range.end());
        assert!(
            DATAGRAM_MTU_TARGET_MIN <= start && start <= DATAGRAM_MTU_TARGET_MAX,
            "mtu target {} out of bounds [{}, {}]",
            start,
            DATAGRAM_MTU_TARGET_MIN,
            DATAGRAM_MTU_TARGET_MAX,
        );
        assert!(
            start <= end,
            "mtu range start must be <= end, got {}..={}",
            start,
            end,
        );
        self.mtu = range;
        self
    }

    /// Get the configured target MTU (the value str0m aims for).
    pub fn mtu(&self) -> usize {
        *self.mtu.start()
    }

    /// Get the configured warn threshold above which outgoing packets
    /// trigger a warning trace.
    pub fn mtu_warn(&self) -> usize {
        *self.mtu.end()
    }

    /// Create a [`Rtc`] from the configuration.
    pub fn build(self, start: Instant) -> Rtc {
        Rtc::new_from_config(self, start).expect("Failed to create Rtc from config")
    }

    /// Sets the congestion control of the SCTP sender: the policy, how lost
    /// chunks are found, and pacing.
    ///
    /// The default is [`SctpCongestion::fileos`]: Reno, RACK-TLP (RFC 8985) and
    /// pacing. [`SctpCongestion::default`] is upstream dcsctp's: Reno, the
    /// 3-dupack rule and no pacing.
    ///
    /// fileOS fork: not in upstream str0m.
    pub fn set_sctp_congestion(mut self, congestion: SctpCongestion) -> Self {
        self.sctp_congestion = Some(congestion);
        self
    }
}

#[derive(Clone)]
pub(crate) struct IceLocalPreference(pub(crate) Arc<dyn LocalPreference>);

impl fmt::Debug for IceLocalPreference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IceLocalPreference").finish_non_exhaustive()
    }
}

impl Default for RtcConfig {
    fn default() -> Self {
        Self {
            local_ice_credentials: None,
            dtls_cert: None,
            fingerprint_verification: true,
            ice_lite: false,
            ice_local_preference: None,
            initial_stun_rto: None,
            max_stun_rto: None,
            max_stun_retransmits: None,
            sctp_max_buffered_amount: crate::sctp::DEFAULT_MAX_BUFFERED_AMOUNT,
            sctp_max_message_size: crate::sctp::LOCAL_MAX_MESSAGE_SIZE,
            sctp_receive_window: crate::sctp::DEFAULT_RECEIVE_WINDOW,
            sctp_max_retransmissions: None,
            sctp_max_init_retransmits: None,
            channel_priority: None,
            sctp_congestion: None,
            sctp_zero_checksum: false,
            dtls_version: DtlsVersion::Dtls12,
            dtls_rng_seed: None,
            dtls_server_cookie: false,
            mtu: DATAGRAM_MTU_TARGET..=DATAGRAM_MTU_WARN,
        }
    }
}

// fileOS fork: upstream's unit tests of this file, less the ones that use
// what the fork does not have (see FORK.md).
#[cfg(test)]
mod upstream_test {
    use super::*;

    #[test]
    fn sctp_max_message_size_round_trips() {
        assert_eq!(
            RtcConfig::default().sctp_max_message_size(),
            crate::sctp::LOCAL_MAX_MESSAGE_SIZE
        );
        for bytes in [0, 32 * 1024, 512 * 1024, u32::MAX] {
            let config = RtcConfig::new().set_sctp_max_message_size(bytes);
            assert_eq!(config.clone().sctp_max_message_size(), bytes);
        }
    }

    #[test]
    fn default_mtu_is_datagram_mtu_target() {
        let cfg = RtcConfig::default();
        assert_eq!(cfg.mtu(), DATAGRAM_MTU_TARGET);
        assert_eq!(cfg.mtu_warn(), DATAGRAM_MTU_WARN);
    }

    #[test]
    fn set_mtu_round_trips() {
        let cfg = RtcConfig::default().set_mtu(900..=1400);
        assert_eq!(cfg.mtu(), 900);
        assert_eq!(cfg.mtu_warn(), 1400);

        let cfg = RtcConfig::default().set_mtu(900..=usize::MAX);
        assert_eq!(cfg.mtu(), 900);
        assert_eq!(cfg.mtu_warn(), usize::MAX);
    }

    #[test]
    fn set_mtu_accepts_equal_bounds() {
        let cfg = RtcConfig::default().set_mtu(1200..=1200);
        assert_eq!(cfg.mtu(), 1200);
        assert_eq!(cfg.mtu_warn(), 1200);

        let cfg = RtcConfig::default().set_mtu(DATAGRAM_MTU_TARGET_MIN..=DATAGRAM_MTU_TARGET_MIN);
        assert_eq!(cfg.mtu(), DATAGRAM_MTU_TARGET_MIN);

        let cfg = RtcConfig::default().set_mtu(DATAGRAM_MTU_TARGET_MAX..=DATAGRAM_MTU_TARGET_MAX);
        assert_eq!(cfg.mtu(), DATAGRAM_MTU_TARGET_MAX);
    }

    #[test]
    #[should_panic(expected = "mtu target")]
    fn set_mtu_panics_on_target_below_min() {
        let _ = RtcConfig::default().set_mtu((DATAGRAM_MTU_TARGET_MIN - 1)..=usize::MAX);
    }

    #[test]
    #[should_panic(expected = "mtu target")]
    fn set_mtu_panics_on_target_above_max() {
        let _ = RtcConfig::default().set_mtu((DATAGRAM_MTU_TARGET_MAX + 1)..=usize::MAX);
    }

    #[test]
    #[should_panic(expected = "mtu range start must be <= end")]
    fn set_mtu_panics_on_inverted_range() {
        let _ = RtcConfig::default().set_mtu(RangeInclusive::new(1300, 1299));
    }
}
