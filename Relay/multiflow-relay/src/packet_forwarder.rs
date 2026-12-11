#![cfg_attr(not(test), allow(dead_code))] // The live wire/TUN integration is gated on a client contract.

//! Opt-in, bounded packet bridge. It receives complete packets only after the
//! transport's authentication, AEAD, replay, and reassembly checks. The
//! localhost lab calls this module; real Linux TUN forwarding remains disabled.

use crate::tun::{validate_ip_packet, TunDevice};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::io::{self, Read, Write};

/// An authorization gate only; it never activates TUN or live forwarding.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ForwardingAuthPolicy {
    #[default]
    Disabled,
    VerifiedCredentialOnly,
}

impl ForwardingAuthPolicy {
    pub fn is_disabled(&self) -> bool {
        matches!(self, Self::Disabled)
    }

    pub fn validate_configuration(
        self,
        psk: Option<&[u8]>,
        allowlisted_client_count: usize,
    ) -> Result<(), String> {
        if self.is_disabled() {
            return Ok(());
        }
        if let Some(psk) = psk {
            if psk.len() != 32 {
                return Err("IP forwarding requires an exact 32-byte PSK".into());
            }
        }
        if psk.is_none() && allowlisted_client_count == 0 {
            return Err("IP forwarding requires a PSK or allowlisted client key".into());
        }
        Ok(())
    }

    pub fn permits_session(
        self,
        handshake_accepted: bool,
        psk_verified: bool,
        allowlisted_signature_verified: bool,
    ) -> bool {
        matches!(self, Self::VerifiedCredentialOnly)
            && handshake_accepted
            && (psk_verified || allowlisted_signature_verified)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ForwardingConfig {
    pub enabled: bool,
    pub max_packet_bytes: usize,
    pub max_queue_packets: usize,
    pub max_queue_bytes: usize,
}

impl Default for ForwardingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_packet_bytes: 1280,
            max_queue_packets: 256,
            max_queue_bytes: 512 * 1024,
        }
    }
}

impl ForwardingConfig {
    fn validate(&self) -> Result<(), ForwardError> {
        if !(1280..=65535).contains(&self.max_packet_bytes) {
            return Err(ForwardError::InvalidConfig(
                "max_packet_bytes must be 1280-65535",
            ));
        }
        if !(1..=4096).contains(&self.max_queue_packets) {
            return Err(ForwardError::InvalidConfig(
                "max_queue_packets must be 1-4096",
            ));
        }
        if self.max_queue_bytes < self.max_packet_bytes || self.max_queue_bytes > 16 * 1024 * 1024 {
            return Err(ForwardError::InvalidConfig(
                "max_queue_bytes must fit one packet and be at most 16 MiB",
            ));
        }
        Ok(())
    }
}

#[derive(Debug)]
pub(crate) enum ForwardError {
    Disabled,
    Cancelled,
    InvalidConfig(&'static str),
    InvalidPacket(&'static str),
    UnauthenticatedSession,
    SourceNotAllowed,
    NoSessionRoute,
    QueueFull,
    Io(io::Error),
}

impl std::fmt::Display for ForwardError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Disabled => write!(formatter, "packet forwarding is disabled"),
            Self::Cancelled => write!(formatter, "packet forwarding was cancelled"),
            Self::InvalidConfig(message) => {
                write!(formatter, "invalid forwarding config: {message}")
            }
            Self::InvalidPacket(message) => write!(formatter, "invalid IP packet: {message}"),
            Self::UnauthenticatedSession => write!(formatter, "session is not authenticated"),
            Self::SourceNotAllowed => write!(formatter, "packet source is not assigned to session"),
            Self::NoSessionRoute => write!(formatter, "no session route for TUN packet"),
            Self::QueueFull => write!(formatter, "packet forwarding queue is full"),
            Self::Io(error) => write!(formatter, "packet forwarding I/O failed: {error}"),
        }
    }
}

impl std::error::Error for ForwardError {}

/// The production adapter must require a verified PSK or allowlisted client key
/// in the live session table, and bind each inner source IP to that session.
/// `send_packet` must encapsulate one complete IP packet in authenticated R2C
/// DATA with fresh sequence/nonce values; on WouldBlock, nothing was sent.
pub(crate) trait PacketTransport {
    fn is_authenticated_session(&self, session_id: u64) -> bool;
    fn is_allowed_source(&self, session_id: u64, packet: &[u8]) -> bool;
    fn session_for_packet(&self, packet: &[u8]) -> Option<u64>;
    fn send_packet(&mut self, session_id: u64, packet: &[u8]) -> io::Result<()>;
}

/// Packet-oriented TUN I/O. A read or write corresponds to exactly one IP packet.
pub(crate) trait PacketTun {
    fn read_packet(&mut self) -> io::Result<Vec<u8>>;
    fn write_packet(&mut self, packet: &[u8]) -> io::Result<()>;
    fn write_packet_for_session(&mut self, _session_id: u64, packet: &[u8]) -> io::Result<()> {
        self.write_packet(packet)
    }
    fn revoke_session(&mut self, _session_id: u64) {}
    fn authorize_session(&mut self, _session_id: u64) -> io::Result<()> {
        Ok(())
    }
    fn cancel(&mut self) {}
}

impl<I: Read + Write> PacketTun for TunDevice<I> {
    fn read_packet(&mut self) -> io::Result<Vec<u8>> {
        TunDevice::read_packet(self)
    }

    fn write_packet(&mut self, packet: &[u8]) -> io::Result<()> {
        TunDevice::write_packet(self, packet)
    }
}

struct QueuedPacket {
    session_id: u64,
    bytes: Vec<u8>,
}

pub(crate) struct PacketForwarder<T: PacketTransport, U: PacketTun> {
    config: ForwardingConfig,
    transport: T,
    tun: U,
    to_tun: VecDeque<QueuedPacket>,
    to_client: VecDeque<QueuedPacket>,
    queued_bytes: usize,
    cancelled: bool,
}

impl<T: PacketTransport, U: PacketTun> PacketForwarder<T, U> {
    pub fn new(config: ForwardingConfig, transport: T, tun: U) -> Result<Self, ForwardError> {
        config.validate()?;
        Ok(Self {
            config,
            transport,
            tun,
            to_tun: VecDeque::new(),
            to_client: VecDeque::new(),
            queued_bytes: 0,
            cancelled: false,
        })
    }

    pub fn queued_packets(&self) -> usize {
        self.to_tun.len() + self.to_client.len()
    }

    pub fn queued_bytes(&self) -> usize {
        self.queued_bytes
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled
    }

    pub fn cancel(&mut self) {
        self.cancelled = true;
        self.tun.cancel();
        self.to_tun.clear();
        self.to_client.clear();
        self.queued_bytes = 0;
    }

    /// Remove both directions before releasing a session's address grant.
    pub fn revoke_session(&mut self, session_id: u64) {
        self.tun.revoke_session(session_id);
        self.to_tun.retain(|packet| packet.session_id != session_id);
        self.to_client
            .retain(|packet| packet.session_id != session_id);
        self.queued_bytes = self
            .to_tun
            .iter()
            .chain(&self.to_client)
            .map(|packet| packet.bytes.len())
            .sum();
    }

    pub fn authorize_session(&mut self, session_id: u64) -> Result<(), ForwardError> {
        self.ensure_active()?;
        if !self.transport.is_authenticated_session(session_id) {
            return Err(ForwardError::UnauthenticatedSession);
        }
        self.tun
            .authorize_session(session_id)
            .map_err(ForwardError::Io)?;
        Ok(())
    }

    fn ensure_active(&self) -> Result<(), ForwardError> {
        if self.cancelled {
            Err(ForwardError::Cancelled)
        } else if !self.config.enabled {
            Err(ForwardError::Disabled)
        } else {
            Ok(())
        }
    }

    fn validate_packet(&self, packet: &[u8]) -> Result<(), ForwardError> {
        validate_ip_packet(packet, self.config.max_packet_bytes)
            .map_err(ForwardError::InvalidPacket)
    }

    fn has_capacity(&self, bytes: usize) -> bool {
        self.queued_packets() < self.config.max_queue_packets
            && self
                .queued_bytes
                .checked_add(bytes)
                .is_some_and(|total| total <= self.config.max_queue_bytes)
    }

    /// Accept only complete DATA messages from an authenticated, replay-checked
    /// session. The session is checked again immediately before TUN delivery.
    pub fn enqueue_client_packet(
        &mut self,
        session_id: u64,
        packet: Vec<u8>,
    ) -> Result<(), ForwardError> {
        self.ensure_active()?;
        if !self.transport.is_authenticated_session(session_id) {
            return Err(ForwardError::UnauthenticatedSession);
        }
        self.validate_packet(&packet)?;
        if !self.transport.is_allowed_source(session_id, &packet) {
            return Err(ForwardError::SourceNotAllowed);
        }
        if !self.has_capacity(packet.len()) {
            return Err(ForwardError::QueueFull);
        }
        self.queued_bytes += packet.len();
        self.to_tun.push_back(QueuedPacket {
            session_id,
            bytes: packet,
        });
        Ok(())
    }

    /// Poll once; production callers must use nonblocking I/O or a dedicated
    /// worker. A missing or disconnected client never receives TUN traffic.
    pub fn poll_tun_once(&mut self) -> Result<bool, ForwardError> {
        self.ensure_active()?;
        let packet = match self.tun.read_packet() {
            Ok(packet) => packet,
            Err(error) if is_retryable(&error) => return Ok(false),
            Err(error) => {
                self.cancel();
                return Err(ForwardError::Io(error));
            }
        };
        self.validate_packet(&packet)?;
        let session_id = self
            .transport
            .session_for_packet(&packet)
            .ok_or(ForwardError::NoSessionRoute)?;
        if !self.transport.is_authenticated_session(session_id) {
            return Err(ForwardError::UnauthenticatedSession);
        }
        if !self.has_capacity(packet.len()) {
            return Err(ForwardError::QueueFull);
        }
        self.queued_bytes += packet.len();
        self.to_client.push_back(QueuedPacket {
            session_id,
            bytes: packet,
        });
        Ok(true)
    }

    pub fn drain_to_tun_once(&mut self) -> Result<bool, ForwardError> {
        self.ensure_active()?;
        let Some(packet) = self.to_tun.pop_front() else {
            return Ok(false);
        };
        self.queued_bytes -= packet.bytes.len();
        if !self.transport.is_authenticated_session(packet.session_id) {
            return Err(ForwardError::UnauthenticatedSession);
        }
        if !self
            .transport
            .is_allowed_source(packet.session_id, &packet.bytes)
        {
            return Err(ForwardError::SourceNotAllowed);
        }
        match self
            .tun
            .write_packet_for_session(packet.session_id, &packet.bytes)
        {
            Ok(()) => Ok(true),
            Err(error) if is_retryable(&error) => {
                self.queued_bytes += packet.bytes.len();
                self.to_tun.push_front(packet);
                Ok(false)
            }
            Err(error) => {
                self.cancel();
                Err(ForwardError::Io(error))
            }
        }
    }

    pub fn drain_to_client_once(&mut self) -> Result<bool, ForwardError> {
        self.ensure_active()?;
        let Some(packet) = self.to_client.pop_front() else {
            return Ok(false);
        };
        self.queued_bytes -= packet.bytes.len();
        if !self.transport.is_authenticated_session(packet.session_id) {
            return Err(ForwardError::UnauthenticatedSession);
        }
        // Ownership may have changed after a TUN read but before UDP delivery.
        if self.transport.session_for_packet(&packet.bytes) != Some(packet.session_id) {
            return Err(ForwardError::NoSessionRoute);
        }
        match self.transport.send_packet(packet.session_id, &packet.bytes) {
            Ok(()) => Ok(true),
            Err(error) if is_retryable(&error) => {
                self.queued_bytes += packet.bytes.len();
                self.to_client.push_front(packet);
                Ok(false)
            }
            Err(error) => {
                self.cancel();
                Err(ForwardError::Io(error))
            }
        }
    }
}

fn is_retryable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    const SESSION: u64 = 42;

    #[derive(Default)]
    struct MockTransport {
        authenticated: HashSet<u64>,
        destination_session: Option<u64>,
        source_allowed: bool,
        sent: Vec<(u64, Vec<u8>)>,
        send_error: Option<io::ErrorKind>,
    }

    impl PacketTransport for MockTransport {
        fn is_authenticated_session(&self, session_id: u64) -> bool {
            self.authenticated.contains(&session_id)
        }
        fn is_allowed_source(&self, _session_id: u64, _packet: &[u8]) -> bool {
            self.source_allowed
        }
        fn session_for_packet(&self, _packet: &[u8]) -> Option<u64> {
            self.destination_session
        }
        fn send_packet(&mut self, session_id: u64, packet: &[u8]) -> io::Result<()> {
            if let Some(kind) = self.send_error {
                return Err(io::Error::from(kind));
            }
            self.sent.push((session_id, packet.to_vec()));
            Ok(())
        }
    }

    #[derive(Default)]
    struct MockTun {
        incoming: VecDeque<Vec<u8>>,
        written: Vec<Vec<u8>>,
        read_error: Option<io::ErrorKind>,
        write_error: Option<io::ErrorKind>,
    }

    impl PacketTun for MockTun {
        fn read_packet(&mut self) -> io::Result<Vec<u8>> {
            if let Some(kind) = self.read_error {
                return Err(io::Error::from(kind));
            }
            self.incoming
                .pop_front()
                .ok_or_else(|| io::Error::from(io::ErrorKind::WouldBlock))
        }
        fn write_packet(&mut self, packet: &[u8]) -> io::Result<()> {
            if let Some(kind) = self.write_error {
                return Err(io::Error::from(kind));
            }
            self.written.push(packet.to_vec());
            Ok(())
        }
    }

    fn ipv4(len: usize) -> Vec<u8> {
        let mut packet = vec![0u8; len];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        packet
    }

    fn bridge() -> PacketForwarder<MockTransport, MockTun> {
        let mut transport = MockTransport::default();
        transport.authenticated.insert(SESSION);
        transport.destination_session = Some(SESSION);
        transport.source_allowed = true;
        PacketForwarder::new(
            ForwardingConfig {
                enabled: true,
                ..ForwardingConfig::default()
            },
            transport,
            MockTun::default(),
        )
        .unwrap()
    }

    #[test]
    fn authorization_policy_requires_verified_credentials() {
        let policy = ForwardingAuthPolicy::VerifiedCredentialOnly;
        assert!(policy.validate_configuration(None, 0).is_err());
        assert!(policy.validate_configuration(Some(&[1u8; 16]), 0).is_err());
        assert!(policy.validate_configuration(Some(&[1u8; 32]), 0).is_ok());
        assert!(policy.validate_configuration(None, 1).is_ok());
        assert!(!policy.permits_session(true, false, false));
        assert!(!policy.permits_session(false, true, false));
        assert!(policy.permits_session(true, true, false));
        assert!(policy.permits_session(true, false, true));
        assert!(!ForwardingAuthPolicy::Disabled.permits_session(true, true, true));
    }

    #[test]
    fn disabled_by_default() {
        let mut forwarder = PacketForwarder::new(
            ForwardingConfig::default(),
            MockTransport::default(),
            MockTun::default(),
        )
        .unwrap();
        assert!(matches!(
            forwarder.enqueue_client_packet(SESSION, ipv4(20)),
            Err(ForwardError::Disabled)
        ));
        assert!(matches!(
            forwarder.poll_tun_once(),
            Err(ForwardError::Disabled)
        ));
    }

    #[test]
    fn authenticated_client_packet_reaches_tun() {
        let mut forwarder = bridge();
        let packet = ipv4(20);
        forwarder
            .enqueue_client_packet(SESSION, packet.clone())
            .unwrap();
        assert_eq!(forwarder.queued_packets(), 1);
        assert!(forwarder.drain_to_tun_once().unwrap());
        assert_eq!(forwarder.tun.written, vec![packet]);
        assert_eq!(forwarder.queued_bytes(), 0);
    }

    #[test]
    fn tun_packet_reaches_authenticated_client() {
        let mut forwarder = bridge();
        let packet = ipv4(24);
        forwarder.tun.incoming.push_back(packet.clone());
        assert!(forwarder.poll_tun_once().unwrap());
        assert!(forwarder.drain_to_client_once().unwrap());
        assert_eq!(forwarder.transport.sent, vec![(SESSION, packet)]);
    }

    #[test]
    fn unauthenticated_and_disconnected_sessions_are_rejected() {
        let mut forwarder = bridge();
        assert!(matches!(
            forwarder.enqueue_client_packet(99, ipv4(20)),
            Err(ForwardError::UnauthenticatedSession)
        ));
        forwarder.enqueue_client_packet(SESSION, ipv4(20)).unwrap();
        forwarder.transport.authenticated.remove(&SESSION);
        assert!(matches!(
            forwarder.drain_to_tun_once(),
            Err(ForwardError::UnauthenticatedSession)
        ));
        assert!(forwarder.tun.written.is_empty());
        forwarder.tun.incoming.push_back(ipv4(20));
        assert!(matches!(
            forwarder.poll_tun_once(),
            Err(ForwardError::UnauthenticatedSession)
        ));
        assert_eq!(forwarder.queued_packets(), 0);
    }

    #[test]
    fn disconnected_client_drops_queued_tun_packet() {
        let mut forwarder = bridge();
        forwarder.tun.incoming.push_back(ipv4(20));
        forwarder.poll_tun_once().unwrap();
        forwarder.transport.authenticated.remove(&SESSION);
        assert!(matches!(
            forwarder.drain_to_client_once(),
            Err(ForwardError::UnauthenticatedSession)
        ));
        assert!(forwarder.transport.sent.is_empty());
    }

    #[test]
    fn changed_destination_owner_cannot_receive_queued_return_packet() {
        let mut forwarder = bridge();
        forwarder.tun.incoming.push_back(ipv4(20));
        assert!(forwarder.poll_tun_once().unwrap());
        forwarder.transport.destination_session = Some(SESSION + 1);
        assert!(matches!(
            forwarder.drain_to_client_once(),
            Err(ForwardError::NoSessionRoute)
        ));
        assert!(forwarder.transport.sent.is_empty());
        assert_eq!(forwarder.queued_packets(), 0);
    }

    #[test]
    fn invalid_packets_and_missing_routes_are_rejected() {
        let mut forwarder = bridge();
        let mut invalid = ipv4(20);
        invalid[2..4].copy_from_slice(&21u16.to_be_bytes());
        assert!(matches!(
            forwarder.enqueue_client_packet(SESSION, invalid.clone()),
            Err(ForwardError::InvalidPacket(_))
        ));
        forwarder.tun.incoming.push_back(invalid);
        assert!(matches!(
            forwarder.poll_tun_once(),
            Err(ForwardError::InvalidPacket(_))
        ));
        forwarder.transport.destination_session = None;
        forwarder.tun.incoming.push_back(ipv4(20));
        assert!(matches!(
            forwarder.poll_tun_once(),
            Err(ForwardError::NoSessionRoute)
        ));
        assert_eq!(forwarder.queued_packets(), 0);
    }

    #[test]
    fn queue_limits_are_shared_across_both_directions() {
        let mut forwarder = bridge();
        forwarder.config.max_queue_packets = 1;
        forwarder.enqueue_client_packet(SESSION, ipv4(20)).unwrap();
        forwarder.tun.incoming.push_back(ipv4(20));
        assert!(matches!(
            forwarder.poll_tun_once(),
            Err(ForwardError::QueueFull)
        ));
        assert_eq!(forwarder.queued_packets(), 1);

        let mut forwarder = bridge();
        forwarder.config.max_queue_bytes = 1280;
        forwarder.enqueue_client_packet(SESSION, ipv4(700)).unwrap();
        forwarder.tun.incoming.push_back(ipv4(700));
        assert!(matches!(
            forwarder.poll_tun_once(),
            Err(ForwardError::QueueFull)
        ));
        assert_eq!(forwarder.queued_bytes(), 700);
    }

    #[test]
    fn source_address_policy_blocks_spoofed_client_packet() {
        let mut forwarder = bridge();
        forwarder.transport.source_allowed = false;
        assert!(matches!(
            forwarder.enqueue_client_packet(SESSION, ipv4(20)),
            Err(ForwardError::SourceNotAllowed)
        ));
        assert_eq!(forwarder.queued_packets(), 0);
    }

    #[test]
    fn oversize_packets_and_invalid_limits_are_rejected() {
        let mut forwarder = bridge();
        let large = ipv4(1281);
        assert!(matches!(
            forwarder.enqueue_client_packet(SESSION, large.clone()),
            Err(ForwardError::InvalidPacket(_))
        ));
        forwarder.tun.incoming.push_back(large);
        assert!(matches!(
            forwarder.poll_tun_once(),
            Err(ForwardError::InvalidPacket(_))
        ));
        assert_eq!(forwarder.queued_bytes(), 0);

        let bad_config = ForwardingConfig {
            enabled: true,
            max_queue_packets: 0,
            ..ForwardingConfig::default()
        };
        assert!(matches!(
            PacketForwarder::new(bad_config, MockTransport::default(), MockTun::default()),
            Err(ForwardError::InvalidConfig(_))
        ));
    }

    #[test]
    fn client_send_errors_preserve_or_cancel_queues() {
        let mut forwarder = bridge();
        forwarder.tun.incoming.push_back(ipv4(20));
        forwarder.poll_tun_once().unwrap();
        forwarder.transport.send_error = Some(io::ErrorKind::WouldBlock);
        assert!(!forwarder.drain_to_client_once().unwrap());
        assert_eq!(forwarder.queued_packets(), 1);
        forwarder.transport.send_error = Some(io::ErrorKind::BrokenPipe);
        assert!(matches!(
            forwarder.drain_to_client_once(),
            Err(ForwardError::Io(_))
        ));
        assert!(forwarder.is_cancelled());
        assert_eq!(forwarder.queued_packets(), 0);
    }

    #[test]
    fn cancellation_clears_queues_and_rejects_future_work() {
        let mut forwarder = bridge();
        forwarder.enqueue_client_packet(SESSION, ipv4(20)).unwrap();
        forwarder.cancel();
        assert!(forwarder.is_cancelled());
        assert_eq!(forwarder.queued_packets(), 0);
        assert_eq!(forwarder.queued_bytes(), 0);
        assert!(matches!(
            forwarder.drain_to_tun_once(),
            Err(ForwardError::Cancelled)
        ));
    }

    #[test]
    fn revocation_drains_only_its_session_packets() {
        let mut forwarder = bridge();
        forwarder.enqueue_client_packet(SESSION, ipv4(20)).unwrap();
        forwarder.tun.incoming.push_back(ipv4(20));
        forwarder.poll_tun_once().unwrap();
        assert_eq!(forwarder.queued_packets(), 2);
        forwarder.revoke_session(SESSION);
        assert_eq!(forwarder.queued_packets(), 0);
        assert_eq!(forwarder.queued_bytes(), 0);
        assert!(!forwarder.is_cancelled());
    }

    #[test]
    fn retryable_io_keeps_packet_but_fatal_io_cancels() {
        let mut forwarder = bridge();
        forwarder.enqueue_client_packet(SESSION, ipv4(20)).unwrap();
        forwarder.tun.write_error = Some(io::ErrorKind::WouldBlock);
        assert!(!forwarder.drain_to_tun_once().unwrap());
        assert_eq!(forwarder.queued_packets(), 1);
        forwarder.tun.write_error = Some(io::ErrorKind::BrokenPipe);
        assert!(matches!(
            forwarder.drain_to_tun_once(),
            Err(ForwardError::Io(_))
        ));
        assert!(forwarder.is_cancelled());
        assert_eq!(forwarder.queued_packets(), 0);
    }
}
