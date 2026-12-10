//! In-process integration harness: real handshake/DATA parsing, AEAD, replay,
//! and reassembly; mock TUN and return network. No sockets or privileges.

use super::*;
use crate::packet_forwarder::{
    ForwardError, ForwardingAuthPolicy, ForwardingConfig, PacketForwarder, PacketTransport,
    PacketTun,
};
use ed25519_dalek::Signer;
use hmac::{Hmac, Mac};
use sha2::Digest;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::io;
use std::rc::Rc;

const SESSION: u64 = 0x1020_3040;
const CLIENT_V4: [u8; 4] = [10, 77, 0, 2];
const REMOTE_V4: [u8; 4] = [1, 1, 1, 1];
const CLIENT_V6: [u8; 16] = [0xfd, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
const REMOTE_V6: [u8; 16] = [0x26, 0x06, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

fn peer() -> SocketAddr {
    "127.0.0.1:40000".parse().unwrap()
}

fn psk() -> Vec<u8> {
    vec![0x5a; 32]
}

fn config_with_psk_policy() -> RelayConfig {
    RelayConfig {
        ip_forwarding_authorization: ForwardingAuthPolicy::VerifiedCredentialOnly,
        ..RelayConfig::default()
    }
}

fn ipv4(source: [u8; 4], destination: [u8; 4]) -> Vec<u8> {
    let mut packet = vec![0u8; 24];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&24u16.to_be_bytes());
    packet[12..16].copy_from_slice(&source);
    packet[16..20].copy_from_slice(&destination);
    packet[20..24].copy_from_slice(&[1, 2, 3, 4]);
    packet
}

fn ipv6(source: [u8; 16], destination: [u8; 16]) -> Vec<u8> {
    let mut packet = vec![0u8; 44];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&4u16.to_be_bytes());
    packet[8..24].copy_from_slice(&source);
    packet[24..40].copy_from_slice(&destination);
    packet[40..44].copy_from_slice(&[5, 6, 7, 8]);
    packet
}

fn handshake_wire(
    session_id: u64,
    supplied_psk: Option<&[u8]>,
    client_key: Option<&SigningKey>,
) -> Vec<u8> {
    let mut init = HandshakeInit {
        session_id,
        timestamp_ms: unix_now_ms(),
        client_nonce: [0x23; 16],
        client_ephemeral_pub: [0x37; 32],
        client_identity_pub: client_key
            .map(|key| key.verifying_key().to_bytes())
            .unwrap_or([0; 32]),
        client_signature: [0; 64],
        psk_mac_tag: [0; 32],
    };
    if let Some(key) = client_key {
        let mut message = b"Multiflow-Client-Auth-v2".to_vec();
        message.extend_from_slice(&init.transcript_prefix());
        init.client_signature = key.sign(&message).to_bytes();
    }
    if let Some(psk) = supplied_psk {
        let digest = Sha256::digest(psk);
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&digest).unwrap();
        mac.update(b"Multiflow-PSK-v2");
        mac.update(&init.transcript_prefix());
        init.psk_mac_tag = mac.finalize().into_bytes().into();
    }
    let mut payload = Vec::with_capacity(192);
    payload.extend_from_slice(&init.transcript_prefix());
    payload.extend_from_slice(&init.client_signature);
    payload.extend_from_slice(&init.psk_mac_tag);
    let header = FrameHeader {
        magic: protocol::MAGIC,
        version: protocol::VERSION,
        frame_type: FrameType::HandshakeInit,
        flags: 0,
        path_id: 1,
        fragment_index: 0,
        fragment_count: 1,
        session_id,
        packet_sequence: 1,
        stream_sequence: 0,
        message_id: 0,
        payload_length: 0,
        reserved: 0,
    };
    protocol::encode_unencrypted_handshake(&header, &payload).unwrap()
}

#[derive(Default)]
struct MockTunState {
    incoming: VecDeque<Vec<u8>>,
    written: Vec<Vec<u8>>,
}

struct MockTun(Rc<RefCell<MockTunState>>);

impl PacketTun for MockTun {
    fn read_packet(&mut self) -> io::Result<Vec<u8>> {
        self.0
            .borrow_mut()
            .incoming
            .pop_front()
            .ok_or_else(|| io::Error::from(io::ErrorKind::WouldBlock))
    }

    fn write_packet(&mut self, packet: &[u8]) -> io::Result<()> {
        self.0.borrow_mut().written.push(packet.to_vec());
        Ok(())
    }
}

struct MockNetwork {
    server: Rc<RefCell<RelayServer>>,
    sent: Rc<RefCell<Vec<(u64, Vec<u8>)>>>,
}

impl PacketTransport for MockNetwork {
    fn is_authenticated_session(&self, session_id: u64) -> bool {
        self.server.borrow().is_ip_forwarding_authorized(session_id)
    }

    fn is_allowed_source(&self, session_id: u64, packet: &[u8]) -> bool {
        if session_id != SESSION {
            return false;
        }
        match packet[0] >> 4 {
            4 => packet[12..16] == CLIENT_V4,
            6 => packet[8..24] == CLIENT_V6,
            _ => false,
        }
    }

    fn session_for_packet(&self, packet: &[u8]) -> Option<u64> {
        let addressed_to_client = match packet[0] >> 4 {
            4 => packet[16..20] == CLIENT_V4,
            6 => packet[24..40] == CLIENT_V6,
            _ => false,
        };
        addressed_to_client.then_some(SESSION)
    }

    fn send_packet(&mut self, session_id: u64, packet: &[u8]) -> io::Result<()> {
        self.sent.borrow_mut().push((session_id, packet.to_vec()));
        Ok(())
    }
}

struct Harness {
    server: Rc<RefCell<RelayServer>>,
    tun: Rc<RefCell<MockTunState>>,
    network_sent: Rc<RefCell<Vec<(u64, Vec<u8>)>>>,
    bridge: PacketForwarder<MockNetwork, MockTun>,
}

impl Harness {
    fn new(config: RelayConfig, relay_psk: Option<Vec<u8>>, limits: ForwardingConfig) -> Self {
        let signing_key = SigningKey::from_bytes(&[0x11; 32]);
        let server = Rc::new(RefCell::new(
            RelayServer::new(config, signing_key, relay_psk).unwrap(),
        ));
        let tun = Rc::new(RefCell::new(MockTunState::default()));
        let network_sent = Rc::new(RefCell::new(Vec::new()));
        let network = MockNetwork {
            server: server.clone(),
            sent: network_sent.clone(),
        };
        let bridge = PacketForwarder::new(limits, network, MockTun(tun.clone())).unwrap();
        Self {
            server,
            tun,
            network_sent,
            bridge,
        }
    }

    fn with_psk() -> Self {
        Self::new(
            config_with_psk_policy(),
            Some(psk()),
            ForwardingConfig {
                enabled: true,
                ..ForwardingConfig::default()
            },
        )
    }

    fn handshake(&mut self, supplied_psk: Option<&[u8]>, client_key: Option<&SigningKey>) -> u8 {
        let wire = handshake_wire(SESSION, supplied_psk, client_key);
        let ack = self
            .server
            .borrow_mut()
            .handle_datagram(&wire, peer())
            .unwrap();
        ack[protocol::HEADER_WIRE_SIZE + 8]
    }

    fn wire(
        &self,
        frame_type: FrameType,
        payload: &[u8],
        packet_sequence: u64,
        stream_sequence: u64,
    ) -> Vec<u8> {
        let cipher = self
            .server
            .borrow()
            .sessions
            .get(&SESSION)
            .unwrap()
            .c2r
            .clone();
        let header = FrameHeader {
            magic: protocol::MAGIC,
            version: protocol::VERSION,
            frame_type,
            flags: protocol::FLAG_ENCRYPTED,
            path_id: 1,
            fragment_index: 0,
            fragment_count: 1,
            session_id: SESSION,
            packet_sequence,
            stream_sequence,
            message_id: packet_sequence as u32,
            payload_length: 0,
            reserved: 0,
        };
        cipher.seal_frame(&header, payload).unwrap()
    }

    fn deliver_client_wire(
        &mut self,
        wire: &[u8],
    ) -> (Option<Vec<u8>>, Vec<Result<(), ForwardError>>) {
        let mut complete = Vec::new();
        let ack =
            self.server
                .borrow_mut()
                .handle_datagram_with_sink(wire, peer(), &mut |sid, packet| {
                    complete.push((sid, packet));
                });
        let results = complete
            .into_iter()
            .map(|(sid, packet)| self.bridge.enqueue_client_packet(sid, packet))
            .collect();
        (ack, results)
    }
}

#[test]
fn ipv4_and_ipv6_packets_flow_in_both_directions() {
    let mut harness = Harness::with_psk();
    assert_eq!(harness.handshake(Some(&psk()), None), 1);
    assert!(harness.server.borrow().is_ip_forwarding_authorized(SESSION));

    let outbound = [ipv4(CLIENT_V4, REMOTE_V4), ipv6(CLIENT_V6, REMOTE_V6)];
    for (index, packet) in outbound.iter().enumerate() {
        let wire = harness.wire(FrameType::Data, packet, index as u64 + 1, index as u64 + 1);
        let (ack, results) = harness.deliver_client_wire(&wire);
        assert!(ack.is_some());
        assert_eq!(results.len(), 1);
        assert!(results.into_iter().next().unwrap().is_ok());
        assert!(harness.bridge.drain_to_tun_once().unwrap());
    }
    assert_eq!(harness.tun.borrow().written, outbound);

    let inbound = [ipv4(REMOTE_V4, CLIENT_V4), ipv6(REMOTE_V6, CLIENT_V6)];
    for packet in &inbound {
        harness.tun.borrow_mut().incoming.push_back(packet.clone());
        assert!(harness.bridge.poll_tun_once().unwrap());
        assert!(harness.bridge.drain_to_client_once().unwrap());
    }
    assert_eq!(
        harness.network_sent.borrow().as_slice(),
        &[(SESSION, inbound[0].clone()), (SESSION, inbound[1].clone())]
    );
}

#[test]
fn anonymous_benchmark_session_is_accepted_but_never_forwarded() {
    let mut harness = Harness::new(
        RelayConfig::default(),
        None,
        ForwardingConfig {
            enabled: true,
            ..ForwardingConfig::default()
        },
    );
    assert_eq!(harness.handshake(None, None), 1);
    assert!(!harness.server.borrow().is_ip_forwarding_authorized(SESSION));
    let wire = harness.wire(FrameType::Data, b"benchmark bytes", 1, 1);
    let (ack, results) = harness.deliver_client_wire(&wire);
    assert!(ack.is_some());
    assert!(results.is_empty());
    assert_eq!(
        harness.server.borrow().sessions[&SESSION].reconstructed_bytes,
        15
    );
    assert!(harness.tun.borrow().written.is_empty());
}

#[test]
fn opt_in_requires_strong_credential_and_rejects_bad_psk() {
    let signing = SigningKey::from_bytes(&[0x11; 32]);
    assert!(RelayServer::new(config_with_psk_policy(), signing.clone(), None).is_err());
    assert!(RelayServer::new(config_with_psk_policy(), signing, Some(vec![1; 16])).is_err());

    let mut harness = Harness::with_psk();
    assert_eq!(harness.handshake(Some(&[0x44; 32]), None), 0);
    assert!(!harness.server.borrow().is_ip_forwarding_authorized(SESSION));
    assert!(!harness.server.borrow().sessions.contains_key(&SESSION));
}

#[test]
fn allowlisted_signed_client_can_forward_without_psk() {
    let client_key = SigningKey::from_bytes(&[0x77; 32]);
    let mut config = RelayConfig::default();
    config.ip_forwarding_authorization = ForwardingAuthPolicy::VerifiedCredentialOnly;
    config.allowed_client_pubkeys_hex = vec![encode_hex(&client_key.verifying_key().to_bytes())];
    let mut harness = Harness::new(
        config,
        None,
        ForwardingConfig {
            enabled: true,
            ..ForwardingConfig::default()
        },
    );
    assert_eq!(harness.handshake(None, Some(&client_key)), 1);
    assert!(harness.server.borrow().is_ip_forwarding_authorized(SESSION));
    let packet = ipv4(CLIENT_V4, REMOTE_V4);
    let wire = harness.wire(FrameType::Data, &packet, 1, 1);
    let (_, results) = harness.deliver_client_wire(&wire);
    assert!(results.into_iter().next().unwrap().is_ok());
    assert!(harness.bridge.drain_to_tun_once().unwrap());
    assert_eq!(harness.tun.borrow().written, vec![packet]);
}

#[test]
fn replay_and_tampered_frames_never_reach_tun() {
    let mut harness = Harness::with_psk();
    assert_eq!(harness.handshake(Some(&psk()), None), 1);
    let packet = ipv4(CLIENT_V4, REMOTE_V4);
    let wire = harness.wire(FrameType::Data, &packet, 1, 1);
    let (_, results) = harness.deliver_client_wire(&wire);
    assert!(results.into_iter().next().unwrap().is_ok());
    assert!(harness.bridge.drain_to_tun_once().unwrap());
    let (ack, results) = harness.deliver_client_wire(&wire);
    assert!(ack.is_none());
    assert!(results.is_empty());
    assert_eq!(
        harness.server.borrow().sessions[&SESSION].replayed_frames,
        1
    );

    let mut tampered = harness.wire(FrameType::Data, &packet, 2, 2);
    *tampered.last_mut().unwrap() ^= 1;
    let (ack, results) = harness.deliver_client_wire(&tampered);
    assert!(ack.is_none());
    assert!(results.is_empty());
    assert_eq!(harness.tun.borrow().written, vec![packet]);
}

#[test]
fn disconnect_blocks_queued_and_return_packets() {
    let mut harness = Harness::with_psk();
    assert_eq!(harness.handshake(Some(&psk()), None), 1);
    let packet = ipv4(CLIENT_V4, REMOTE_V4);
    let wire = harness.wire(FrameType::Data, &packet, 1, 1);
    let (_, results) = harness.deliver_client_wire(&wire);
    assert!(results.into_iter().next().unwrap().is_ok());

    let mut close_payload = [0u8; protocol::CONTROL_PAYLOAD_SIZE];
    close_payload[1] = 1;
    let close = harness.wire(FrameType::Control, &close_payload, 2, 0);
    assert!(harness.deliver_client_wire(&close).0.is_some());
    assert!(!harness.server.borrow().sessions.contains_key(&SESSION));
    assert!(matches!(
        harness.bridge.drain_to_tun_once(),
        Err(ForwardError::UnauthenticatedSession)
    ));
    harness
        .tun
        .borrow_mut()
        .incoming
        .push_back(ipv4(REMOTE_V4, CLIENT_V4));
    assert!(matches!(
        harness.bridge.poll_tun_once(),
        Err(ForwardError::UnauthenticatedSession)
    ));
    assert!(harness.tun.borrow().written.is_empty());
    assert!(harness.network_sent.borrow().is_empty());
}

#[test]
fn expired_session_keeps_benchmark_ack_but_loses_forwarding_eligibility() {
    let mut harness = Harness::with_psk();
    assert_eq!(harness.handshake(Some(&psk()), None), 1);
    harness
        .server
        .borrow_mut()
        .sessions
        .get_mut(&SESSION)
        .unwrap()
        .last_activity = Instant::now() - Duration::from_secs(120);
    assert!(!harness.server.borrow().is_ip_forwarding_authorized(SESSION));
    let packet = ipv4(CLIENT_V4, REMOTE_V4);
    let wire = harness.wire(FrameType::Data, &packet, 1, 1);
    let (ack, results) = harness.deliver_client_wire(&wire);
    assert!(ack.is_some());
    assert!(results.is_empty());
    assert!(!harness.server.borrow().is_ip_forwarding_authorized(SESSION));
    assert!(harness.tun.borrow().written.is_empty());
}

#[test]
fn malformed_spoofed_and_overflow_packets_are_bounded() {
    let mut harness = Harness::with_psk();
    assert_eq!(harness.handshake(Some(&psk()), None), 1);
    let mut malformed = ipv4(CLIENT_V4, REMOTE_V4);
    malformed[2..4].copy_from_slice(&25u16.to_be_bytes());
    let wire = harness.wire(FrameType::Data, &malformed, 1, 1);
    let (_, results) = harness.deliver_client_wire(&wire);
    assert!(matches!(
        results.into_iter().next().unwrap(),
        Err(ForwardError::InvalidPacket(_))
    ));

    let spoofed = ipv4([10, 77, 0, 9], REMOTE_V4);
    let wire = harness.wire(FrameType::Data, &spoofed, 2, 2);
    let (_, results) = harness.deliver_client_wire(&wire);
    assert!(matches!(
        results.into_iter().next().unwrap(),
        Err(ForwardError::SourceNotAllowed)
    ));
    assert!(harness.tun.borrow().written.is_empty());

    let mut limited = Harness::new(
        config_with_psk_policy(),
        Some(psk()),
        ForwardingConfig {
            enabled: true,
            max_queue_packets: 1,
            ..ForwardingConfig::default()
        },
    );
    assert_eq!(limited.handshake(Some(&psk()), None), 1);
    let packet = ipv4(CLIENT_V4, REMOTE_V4);
    let first = limited.wire(FrameType::Data, &packet, 1, 1);
    let second = limited.wire(FrameType::Data, &packet, 2, 2);
    assert!(limited
        .deliver_client_wire(&first)
        .1
        .into_iter()
        .next()
        .unwrap()
        .is_ok());
    assert!(matches!(
        limited
            .deliver_client_wire(&second)
            .1
            .into_iter()
            .next()
            .unwrap(),
        Err(ForwardError::QueueFull)
    ));
    assert_eq!(limited.bridge.queued_packets(), 1);
    limited
        .tun
        .borrow_mut()
        .incoming
        .push_back(ipv4(REMOTE_V4, CLIENT_V4));
    assert!(matches!(
        limited.bridge.poll_tun_once(),
        Err(ForwardError::QueueFull)
    ));
    assert_eq!(limited.bridge.queued_packets(), 1);
}

#[test]
fn expired_reassembly_gap_emits_one_complete_packet() {
    let mut harness = Harness::with_psk();
    assert_eq!(harness.handshake(Some(&psk()), None), 1);
    let packet = ipv4(CLIENT_V4, REMOTE_V4);
    let wire = harness.wire(FrameType::Data, &packet, 1, 2);
    let (ack, results) = harness.deliver_client_wire(&wire);
    assert!(ack.is_some());
    assert!(results.is_empty());

    let mut completed = Vec::new();
    harness.server.borrow_mut().maintenance_tick_with_sink(
        Instant::now() + Duration::from_secs(1),
        &mut |sid, bytes| completed.push((sid, bytes)),
    );
    assert_eq!(completed.len(), 1);
    let (sid, bytes) = completed.pop().unwrap();
    assert_eq!(bytes, packet);
    harness.bridge.enqueue_client_packet(sid, bytes).unwrap();
    assert!(harness.bridge.drain_to_tun_once().unwrap());
    assert_eq!(harness.tun.borrow().written, vec![packet]);
}

#[test]
fn cancellation_prevents_delivery_after_decryption() {
    let mut harness = Harness::with_psk();
    assert_eq!(harness.handshake(Some(&psk()), None), 1);
    let packet = ipv6(CLIENT_V6, REMOTE_V6);
    let first = harness.wire(FrameType::Data, &packet, 1, 1);
    assert!(harness
        .deliver_client_wire(&first)
        .1
        .into_iter()
        .next()
        .unwrap()
        .is_ok());
    harness.bridge.cancel();
    assert_eq!(harness.bridge.queued_packets(), 0);
    let next = harness.wire(FrameType::Data, &packet, 2, 2);
    assert!(matches!(
        harness
            .deliver_client_wire(&next)
            .1
            .into_iter()
            .next()
            .unwrap(),
        Err(ForwardError::Cancelled)
    ));
    assert!(harness.tun.borrow().written.is_empty());
}
