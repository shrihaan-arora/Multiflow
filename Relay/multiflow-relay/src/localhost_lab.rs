//! Explicit loopback-only packet lab. Uses the real UDP, session, AEAD, replay,
//! forwarder, and R2C paths. Real TUN is a Linux-only, loopback-only opt-in.

use crate::packet_forwarder::{
    ForwardingAuthPolicy, ForwardingConfig, PacketForwarder, PacketTransport, PacketTun,
};
use crate::protocol::{
    FrameHeader, FrameType, HandshakeInit, HEADER_WIRE_SIZE, MAX_TARGET_DATAGRAM_BYTES,
};
use crate::r2c_transport::{AddressGrant, OutboundFrame};
use crate::tun::{TunConfig, TunDevice};
use crate::tun_worker::{ChannelTun, TunWorker};
use crate::{
    current_process_resource_usage, decode_hex, encode_hex, RelayConfig, RelayServer,
    SHUTDOWN_REQUESTED,
};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::rc::Rc;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_LAB_ASSIGNMENTS: usize = 64;
const MAX_LAB_QUEUE_PACKETS: usize = 256;
const MAX_LAB_QUEUE_BYTES: usize = 512 * 1024;
const PUMP_LIMIT: usize = 256;

fn default_queue_packets() -> usize {
    MAX_LAB_QUEUE_PACKETS
}
fn default_queue_bytes() -> usize {
    MAX_LAB_QUEUE_BYTES
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LabAssignment {
    session_id: Option<u64>,
    ipv4: Option<Ipv4Addr>,
    ipv6: Option<Ipv6Addr>,
    allowed_paths: BTreeSet<u8>,
    #[serde(default)]
    client_identity_pubkey_hex: Option<String>,
}

impl LabAssignment {
    fn grant(&self) -> Result<AddressGrant, String> {
        AddressGrant::new(self.ipv4, self.ipv6, self.allowed_paths.clone())
            .map_err(|error| format!("invalid address/path grant: {error:?}"))
    }

    fn identity(&self) -> Result<Option<[u8; 32]>, String> {
        self.client_identity_pubkey_hex
            .as_ref()
            .map(|value| {
                decode_hex(value)?
                    .try_into()
                    .map_err(|_| "client identity must be 32 bytes".to_string())
            })
            .transpose()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LabConfig {
    assignments: Vec<LabAssignment>,
    #[serde(default)]
    mock_tun_worker: bool,
    #[serde(default)]
    linux_tun_worker: bool,
    #[serde(default = "default_queue_packets")]
    max_queue_packets: usize,
    #[serde(default = "default_queue_bytes")]
    max_queue_bytes: usize,
}

impl LabConfig {
    pub fn validate(&self, relay: &RelayConfig) -> Result<(), String> {
        let bind: SocketAddr = relay
            .bind_address
            .parse()
            .map_err(|_| "localhost lab requires a numeric loopback bind address")?;
        if !bind.ip().is_loopback() {
            return Err("localhost lab may bind only to loopback".into());
        }
        if self.linux_tun_worker {
            if let Some(tun) = &relay.tun {
                tun.validate()?;
            }
            if !cfg!(target_os = "linux")
                || self.mock_tun_worker
                || self.assignments.len() != 1
                || self.assignments[0].session_id.is_none()
                || relay.tun.as_ref().is_none_or(|tun| tun.mtu != 1280)
            {
                return Err("Linux TUN lab requires Linux, one fixed assignment, a 1280-byte TUN, and no mock worker".into());
            }
        } else if relay.tun.is_some() {
            return Err("localhost lab cannot open a TUN device without linux_tun_worker".into());
        }
        if relay.ip_forwarding_authorization != ForwardingAuthPolicy::VerifiedCredentialOnly {
            return Err(
                "localhost lab requires verified_credential_only forwarding authorization".into(),
            );
        }
        if relay.psk_hex.is_some() || relay.identity_key_hex.is_some() {
            return Err(
                "localhost lab requires protected key files, not inline key material".into(),
            );
        }
        if self.assignments.is_empty()
            || self.assignments.len() > MAX_LAB_ASSIGNMENTS
            || self.assignments.len() > relay.max_active_sessions
        {
            return Err("localhost lab requires 1-64 assignments within session capacity".into());
        }
        if !(1..=MAX_LAB_QUEUE_PACKETS).contains(&self.max_queue_packets)
            || !(1280..=MAX_LAB_QUEUE_BYTES).contains(&self.max_queue_bytes)
        {
            return Err("localhost lab queue limits are invalid".into());
        }
        let mut sessions = HashSet::new();
        let mut v4 = HashSet::new();
        let mut v6 = HashSet::new();
        let mut identities = HashSet::new();
        for assignment in &self.assignments {
            if let Some(session_id) = assignment.session_id {
                if session_id == 0 || !sessions.insert(session_id) {
                    return Err("duplicate or zero lab session ID".into());
                }
            }
            assignment.grant()?;
            if assignment.ipv4.is_some_and(|address| !v4.insert(address))
                || assignment.ipv6.is_some_and(|address| !v6.insert(address))
            {
                return Err("duplicate inner address in localhost lab".into());
            }
            let identity = assignment.identity()?;
            if self.assignments.len() > 1 && identity.is_none() {
                return Err(
                    "concurrent lab sessions require distinct allowlisted client identities".into(),
                );
            }
            if let Some(identity) = identity {
                if !identities.insert(identity)
                    || !relay
                        .allowed_client_pubkeys_hex
                        .iter()
                        .any(|key| key.eq_ignore_ascii_case(&encode_hex(&identity)))
                {
                    return Err("lab client identity must be unique and allowlisted".into());
                }
            }
        }
        Ok(())
    }
}

struct EchoTun {
    incoming: VecDeque<Vec<u8>>,
    bytes: usize,
    max_packets: usize,
    max_bytes: usize,
}

fn echo_packet(packet: &[u8]) -> io::Result<Vec<u8>> {
    let mut echoed = packet.to_vec();
    match echoed[0] >> 4 {
        4 => {
            let source = echoed[12..16].to_vec();
            echoed.copy_within(16..20, 12);
            echoed[16..20].copy_from_slice(&source);
        }
        6 => {
            let source = echoed[8..24].to_vec();
            echoed.copy_within(24..40, 8);
            echoed[24..40].copy_from_slice(&source);
        }
        _ => return Err(io::ErrorKind::InvalidData.into()),
    }
    Ok(echoed)
}

impl PacketTun for EchoTun {
    fn read_packet(&mut self) -> io::Result<Vec<u8>> {
        let packet = self.incoming.pop_front().ok_or(io::ErrorKind::WouldBlock)?;
        self.bytes -= packet.len();
        Ok(packet)
    }

    fn write_packet(&mut self, packet: &[u8]) -> io::Result<()> {
        if self.incoming.len() >= self.max_packets || self.bytes + packet.len() > self.max_bytes {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let echoed = echo_packet(packet)?;
        self.bytes += echoed.len();
        self.incoming.push_back(echoed);
        Ok(())
    }
}

struct MockWorkerState {
    packets: VecDeque<Vec<u8>>,
    bytes: usize,
    max_packets: usize,
    max_bytes: usize,
}

struct MockWorkerIo(Arc<Mutex<MockWorkerState>>);

impl io::Read for MockWorkerIo {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut state = self.0.lock().expect("mock worker lock");
        let packet = state.packets.pop_front().ok_or(io::ErrorKind::WouldBlock)?;
        state.bytes -= packet.len();
        buf[..packet.len()].copy_from_slice(&packet);
        Ok(packet.len())
    }
}

impl io::Write for MockWorkerIo {
    fn write(&mut self, packet: &[u8]) -> io::Result<usize> {
        let mut state = self.0.lock().expect("mock worker lock");
        if state.packets.len() >= state.max_packets
            || state.bytes.saturating_add(packet.len()) > state.max_bytes
        {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let echoed = echo_packet(packet)?;
        state.bytes += echoed.len();
        state.packets.push_back(echoed);
        Ok(packet.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

enum LabTun {
    Echo(EchoTun),
    Worker {
        channel: ChannelTun,
        state: Arc<Mutex<MockWorkerState>>,
    },
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Linux(ChannelTun),
}

impl PacketTun for LabTun {
    fn read_packet(&mut self) -> io::Result<Vec<u8>> {
        match self {
            Self::Echo(tun) => tun.read_packet(),
            Self::Worker { channel, .. } => channel.read_packet(),
            Self::Linux(channel) => channel.read_packet(),
        }
    }

    fn write_packet(&mut self, packet: &[u8]) -> io::Result<()> {
        match self {
            Self::Echo(tun) => tun.write_packet(packet),
            Self::Worker { channel, .. } => channel.write_packet(packet),
            Self::Linux(channel) => channel.write_packet(packet),
        }
    }

    fn write_packet_for_session(&mut self, session_id: u64, packet: &[u8]) -> io::Result<()> {
        match self {
            Self::Echo(tun) => tun.write_packet_for_session(session_id, packet),
            Self::Worker { channel, .. } => channel.write_packet_for_session(session_id, packet),
            Self::Linux(channel) => channel.write_packet_for_session(session_id, packet),
        }
    }

    fn authorize_session(&mut self, session_id: u64) -> io::Result<()> {
        match self {
            Self::Worker { channel, .. } | Self::Linux(channel) => {
                channel.authorize_session(session_id)
            }
            Self::Echo(_) => Ok(()),
        }
    }

    fn revoke_session(&mut self, session_id: u64) {
        if let Self::Worker { channel, state } = self {
            channel.revoke_session_with(session_id, || {
                let mut state = state.lock().expect("mock worker lock");
                state.packets.clear();
                state.bytes = 0;
            });
        } else if let Self::Linux(channel) = self {
            channel.revoke_session(session_id);
        }
    }

    fn cancel(&mut self) {
        match self {
            Self::Worker { channel, .. } | Self::Linux(channel) => channel.cancel(),
            Self::Echo(_) => {}
        }
    }
}

struct LabTransport {
    server: Rc<RefCell<RelayServer>>,
    socket: Rc<UdpSocket>,
    grants: Rc<RefCell<HashMap<u64, AddressGrant>>>,
}

impl PacketTransport for LabTransport {
    fn is_authenticated_session(&self, session_id: u64) -> bool {
        self.grants.borrow().contains_key(&session_id)
            && self.server.borrow().is_ip_forwarding_authorized(session_id)
            && self
                .server
                .borrow()
                .sessions
                .get(&session_id)
                .is_some_and(|session| session.r2c_transport.grant.is_some())
    }

    fn is_allowed_source(&self, session_id: u64, packet: &[u8]) -> bool {
        self.grants
            .borrow()
            .get(&session_id)
            .is_some_and(|grant| grant.owns_source(packet))
    }

    fn session_for_packet(&self, packet: &[u8]) -> Option<u64> {
        self.grants.borrow().iter().find_map(|(session_id, grant)| {
            (grant.owns_destination(packet) && self.is_authenticated_session(*session_id))
                .then_some(*session_id)
        })
    }

    fn send_packet(&mut self, session_id: u64, packet: &[u8]) -> io::Result<()> {
        let outbound = self
            .server
            .borrow_mut()
            .prepare_r2c_packet(session_id, packet, Instant::now())
            .map_err(|error| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("R2C rejected: {error:?}"),
                )
            })?;
        let expected = outbound.wire.len();
        match self.socket.send_to(&outbound.wire, outbound.peer) {
            Ok(sent) if sent == expected => Ok(()),
            result => {
                let header =
                    FrameHeader::parse(&outbound.wire).expect("prepared frame has valid header");
                if let Some(session) = self.server.borrow_mut().sessions.get_mut(&session_id) {
                    session.r2c_transport.abort_prepared(header.packet_sequence);
                }
                match result {
                    Ok(_) => Err(io::Error::new(io::ErrorKind::WriteZero, "short UDP send")),
                    Err(error) => Err(error),
                }
            }
        }
    }
}

pub(crate) struct LocalhostLab {
    server: Rc<RefCell<RelayServer>>,
    socket: Rc<UdpSocket>,
    bridge: PacketForwarder<LabTransport, LabTun>,
    worker: Option<TunWorker>,
    assignments: Vec<LabAssignment>,
    grants: Rc<RefCell<HashMap<u64, AddressGrant>>>,
    dropped_packets: u64,
    failed_sends: u64,
    real_tun: bool,
    ever_granted: bool,
    terminated: bool,
}

impl LocalhostLab {
    fn new(
        config: RelayConfig,
        signing_key: SigningKey,
        psk: Option<Vec<u8>>,
    ) -> Result<Self, String> {
        let lab_config = config
            .localhost_packet_lab
            .as_ref()
            .ok_or("missing localhost_packet_lab")?;
        lab_config.validate(&config)?;
        let assignments = lab_config.assignments.clone();
        let grants = Rc::new(RefCell::new(HashMap::new()));
        let server = Rc::new(RefCell::new(RelayServer::new(
            config.clone(),
            signing_key,
            psk,
        )?));
        let socket =
            Rc::new(UdpSocket::bind(&config.bind_address).map_err(|error| error.to_string())?);
        socket
            .set_read_timeout(Some(Duration::from_millis(20)))
            .map_err(|error| error.to_string())?;
        socket
            .set_write_timeout(Some(Duration::from_millis(100)))
            .map_err(|error| error.to_string())?;
        let limits = ForwardingConfig {
            enabled: true,
            max_packet_bytes: 1280,
            max_queue_packets: lab_config.max_queue_packets,
            max_queue_bytes: lab_config.max_queue_bytes,
        };
        let (worker, tun) = if lab_config.linux_tun_worker {
            #[cfg(target_os = "linux")]
            {
                let current_net = std::fs::read_link("/proc/self/ns/net").map_err(|error| {
                    format!("cannot inspect current network namespace: {error}")
                })?;
                let init_net = std::fs::read_link("/proc/1/ns/net").map_err(|error| {
                    format!("cannot inspect initial network namespace: {error}")
                })?;
                if current_net == init_net {
                    return Err("Linux TUN lab requires a dedicated network namespace".into());
                }
                let (worker, channel) = TunWorker::open_linux(
                    config.tun.as_ref().expect("validated Linux TUN config"),
                    lab_config.max_queue_packets,
                )
                .map_err(|error| error.to_string())?;
                (Some(worker), LabTun::Linux(channel))
            }
            #[cfg(not(target_os = "linux"))]
            {
                return Err("Linux TUN worker is unavailable on this platform".into());
            }
        } else if lab_config.mock_tun_worker {
            let state = Arc::new(Mutex::new(MockWorkerState {
                packets: VecDeque::new(),
                bytes: 0,
                max_packets: lab_config.max_queue_packets,
                max_bytes: lab_config.max_queue_bytes,
            }));
            let device = TunDevice::with_io(
                &TunConfig {
                    name: "mf_lab".into(),
                    mtu: 1280,
                },
                MockWorkerIo(state.clone()),
            )?;
            let (worker, channel) = TunWorker::spawn(device, lab_config.max_queue_packets)
                .map_err(|error| error.to_string())?;
            (Some(worker), LabTun::Worker { channel, state })
        } else {
            (
                None,
                LabTun::Echo(EchoTun {
                    incoming: VecDeque::new(),
                    bytes: 0,
                    max_packets: lab_config.max_queue_packets,
                    max_bytes: lab_config.max_queue_bytes,
                }),
            )
        };
        let bridge = PacketForwarder::new(
            limits,
            LabTransport {
                server: server.clone(),
                socket: socket.clone(),
                grants: grants.clone(),
            },
            tun,
        )
        .map_err(|error| error.to_string())?;
        Ok(Self {
            server,
            socket,
            bridge,
            worker,
            assignments,
            grants,
            dropped_packets: 0,
            failed_sends: 0,
            real_tun: lab_config.linux_tun_worker,
            ever_granted: false,
            terminated: false,
        })
    }

    fn local_addr(&self) -> SocketAddr {
        self.socket.local_addr().expect("lab socket is bound")
    }

    fn permitted_handshake(&self, raw: &[u8], header: &FrameHeader) -> Option<LabAssignment> {
        if self
            .server
            .borrow()
            .sessions
            .contains_key(&header.session_id)
        {
            return None;
        }
        let init = HandshakeInit::parse(&raw[HEADER_WIRE_SIZE..]).ok()?;
        if init.session_id != header.session_id {
            return None;
        }
        self.assignments
            .iter()
            .find(|assignment| {
                let already_owned = self.grants.borrow().values().any(|grant| {
                    assignment.ipv4.is_some() && assignment.ipv4 == grant.ipv4
                        || assignment.ipv6.is_some() && assignment.ipv6 == grant.ipv6
                });
                !already_owned
                    && assignment
                        .session_id
                        .is_none_or(|id| id == header.session_id)
                    && match assignment.identity() {
                        Ok(Some(expected)) => init.client_identity_pub == expected,
                        Ok(None) => true,
                        Err(_) => false,
                    }
            })
            .cloned()
    }

    fn accept_packets(&mut self, packets: Vec<(u64, Vec<u8>)>) {
        for (session_id, packet) in packets {
            if self
                .bridge
                .enqueue_client_packet(session_id, packet)
                .is_err()
            {
                self.dropped_packets += 1;
            }
        }
        for _ in 0..PUMP_LIMIT {
            if self.bridge.is_cancelled() {
                self.cancel();
                break;
            }
            let to_tun = match self.bridge.drain_to_tun_once() {
                Ok(value) => value,
                Err(_) => {
                    self.dropped_packets += 1;
                    false
                }
            };
            let from_tun = match self.bridge.poll_tun_once() {
                Ok(value) => value,
                Err(_) => {
                    self.dropped_packets += 1;
                    false
                }
            };
            let to_client = match self.bridge.drain_to_client_once() {
                Ok(value) => value,
                Err(_) => {
                    self.dropped_packets += 1;
                    self.failed_sends += 1;
                    false
                }
            };
            if !to_tun && !from_tun && !to_client {
                break;
            }
        }
    }

    fn send_prepared(&mut self, session_id: u64, outbound: OutboundFrame) {
        let expected = outbound.wire.len();
        if !matches!(self.socket.send_to(&outbound.wire, outbound.peer), Ok(sent) if sent == expected)
        {
            self.dropped_packets += 1;
            self.failed_sends += 1;
            if let Ok(header) = FrameHeader::parse(&outbound.wire) {
                if let Some(session) = self.server.borrow_mut().sessions.get_mut(&session_id) {
                    session.r2c_transport.abort_prepared(header.packet_sequence);
                }
            }
            if self.real_tun {
                self.cancel();
            }
        }
    }

    fn pump_once(&mut self) {
        let mut buf = [0u8; MAX_TARGET_DATAGRAM_BYTES + 64];
        match self.socket.recv_from(&mut buf) {
            Ok((len, peer)) if peer.ip().is_loopback() && len <= MAX_TARGET_DATAGRAM_BYTES => {
                if let Ok(header) = FrameHeader::parse(&buf[..len]) {
                    let assignment = (header.frame_type == FrameType::HandshakeInit)
                        .then(|| self.permitted_handshake(&buf[..len], &header))
                        .flatten();
                    if header.frame_type != FrameType::HandshakeInit || assignment.is_some() {
                        let mut packets = Vec::new();
                        let reply = self.server.borrow_mut().handle_datagram_with_sink(
                            &buf[..len],
                            peer,
                            &mut |id, packet| packets.push((id, packet)),
                        );
                        let mut accepted = true;
                        if let Some(assignment) = assignment {
                            if self
                                .server
                                .borrow()
                                .sessions
                                .contains_key(&header.session_id)
                            {
                                accepted = self
                                    .server
                                    .borrow_mut()
                                    .grant_forwarding_addresses(
                                        header.session_id,
                                        assignment.ipv4,
                                        assignment.ipv6,
                                        assignment.allowed_paths.clone(),
                                    )
                                    .is_ok();
                                if accepted {
                                    self.grants.borrow_mut().insert(
                                        header.session_id,
                                        assignment.grant().expect("validated grant"),
                                    );
                                    accepted =
                                        self.bridge.authorize_session(header.session_id).is_ok();
                                    if accepted {
                                        self.ever_granted = true;
                                    }
                                }
                                if !accepted {
                                    self.bridge.revoke_session(header.session_id);
                                    self.grants.borrow_mut().remove(&header.session_id);
                                    self.server.borrow_mut().sessions.remove(&header.session_id);
                                    if self.real_tun {
                                        self.cancel();
                                    }
                                }
                            }
                        }
                        if accepted {
                            if let Some(reply) = reply {
                                let _ = self.socket.send_to(&reply, peer);
                            }
                            self.accept_packets(packets);
                        }
                    }
                }
            }
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => {
                self.server.borrow().log_json(
                    "socket_error",
                    serde_json::json!({ "error": error.to_string() }),
                );
                if self.real_tun {
                    self.cancel();
                    return;
                }
            }
        }
        let now = Instant::now();
        let mut completed = Vec::new();
        self.server
            .borrow_mut()
            .maintenance_tick_with_sink(now, &mut |id, packet| completed.push((id, packet)));
        self.accept_packets(completed);
        let revoked: Vec<u64> = {
            let server = self.server.borrow();
            self.grants
                .borrow()
                .keys()
                .copied()
                .filter(|id| !server.is_ip_forwarding_authorized(*id))
                .collect()
        };
        for id in revoked {
            self.bridge.revoke_session(id);
            self.grants.borrow_mut().remove(&id);
        }
        // Kernel-owned unread packets cannot be attributed after address reuse.
        // End the real-TUN lab before accepting another session.
        if self.real_tun && self.ever_granted && self.grants.borrow().is_empty() {
            self.cancel();
            return;
        }
        self.retry_due(now);
    }

    fn retry_due(&mut self, now: Instant) {
        let pending_ids: Vec<_> = self
            .server
            .borrow()
            .sessions
            .iter()
            .filter_map(|(id, session)| (session.r2c_transport.pending_count() > 0).then_some(*id))
            .collect();
        for session_id in pending_ids {
            let retry_result = self.server.borrow_mut().retry_r2c_due(session_id, now);
            if let Ok(frames) = retry_result {
                for frame in frames {
                    self.send_prepared(session_id, frame);
                    if self.terminated {
                        return;
                    }
                }
            }
        }
    }

    fn cancel(&mut self) {
        self.terminated = true;
        self.bridge.cancel();
        if let Some(worker) = &mut self.worker {
            worker.stop();
        }
        self.grants.borrow_mut().clear();
        for session in self.server.borrow_mut().sessions.values_mut() {
            session.r2c_transport.clear();
        }
    }
}

pub(crate) fn run(config: RelayConfig, signing_key: SigningKey, psk: Option<Vec<u8>>) {
    let mut lab = LocalhostLab::new(config.clone(), signing_key, psk)
        .expect("failed to start localhost packet lab");
    let local_addr = lab.local_addr();
    let pub_bytes = lab.server.borrow().signing_key.verifying_key().to_bytes();
    lab.server.borrow().log_json(
        "relay_listening",
        serde_json::json!({
            "bind": local_addr.to_string(),
            "relay_identity_public_key_hex": encode_hex(&pub_bytes),
            "require_psk": config.require_psk,
            "max_active_sessions": config.max_active_sessions,
            "localhost_packet_lab": true,
        }),
    );
    let mut last_metrics = Instant::now();
    let metrics_period = Duration::from_secs(config.metrics_interval_seconds.max(1));
    while !SHUTDOWN_REQUESTED.load(Ordering::SeqCst) && !lab.terminated {
        lab.pump_once();
        let now = Instant::now();
        if now.saturating_duration_since(last_metrics) >= metrics_period {
            last_metrics = now;
            let (rss_kb, cpu_ms) = current_process_resource_usage();
            lab.server.borrow().log_json(
                "relay_metrics",
                serde_json::json!({
                    "active_sessions": lab.server.borrow().sessions.len(),
                    "rejected_handshakes": lab.server.borrow().total_rejected_handshakes,
                    "max_rss_kb": rss_kb,
                    "cpu_time_ms": cpu_ms,
                    "lab_queued_packets": lab.bridge.queued_packets(),
                    "lab_dropped_packets": lab.dropped_packets,
                    "lab_failed_sends": lab.failed_sends,
                }),
            );
        }
    }
    lab.cancel();
    let active_at_shutdown = lab.server.borrow().sessions.len();
    lab.server.borrow_mut().sessions.clear();
    let (rss_kb, cpu_ms) = current_process_resource_usage();
    lab.server.borrow().log_json(
        "relay_shutting_down",
        serde_json::json!({
            "cleared_sessions": active_at_shutdown, "max_rss_kb": rss_kb, "cpu_time_ms": cpu_ms,
        }),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forwarding_integration_tests::{handshake_wire, handshake_wire_with_nonce};
    use crate::protocol::{encode_ack_payload, CipherContext, FLAG_ENCRYPTED, MAGIC, VERSION};
    use std::net::UdpSocket;
    #[cfg(target_os = "linux")]
    use std::process::Command;

    const FIRST: u64 = 0x1001;
    const SECOND: u64 = 0x1002;
    const FIRST_V4: [u8; 4] = [10, 77, 0, 2];
    const SECOND_V4: [u8; 4] = [10, 77, 0, 3];
    const FIRST_V6: [u8; 16] = [0xfd, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    const REMOTE_V4: [u8; 4] = [1, 1, 1, 1];
    const REMOTE_V6: [u8; 16] = [0x26, 0x06, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

    fn assignment(id: u64, v4: [u8; 4], identity: Option<&SigningKey>) -> LabAssignment {
        LabAssignment {
            session_id: Some(id),
            ipv4: Some(Ipv4Addr::from(v4)),
            ipv6: (id == FIRST).then_some(Ipv6Addr::from(FIRST_V6)),
            allowed_paths: BTreeSet::from([1]),
            client_identity_pubkey_hex: identity
                .map(|key| encode_hex(&key.verifying_key().to_bytes())),
        }
    }

    fn config(assignments: Vec<LabAssignment>) -> RelayConfig {
        RelayConfig {
            bind_address: "127.0.0.1:0".into(),
            ip_forwarding_authorization: ForwardingAuthPolicy::VerifiedCredentialOnly,
            localhost_packet_lab: Some(LabConfig {
                assignments,
                mock_tun_worker: false,
                linux_tun_worker: false,
                max_queue_packets: MAX_LAB_QUEUE_PACKETS,
                max_queue_bytes: MAX_LAB_QUEUE_BYTES,
            }),
            ..RelayConfig::default()
        }
    }

    fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[0x11; 32])
    }
    fn psk() -> Vec<u8> {
        vec![0x5a; 32]
    }
    fn client() -> UdpSocket {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        socket
    }

    fn recv(socket: &UdpSocket) -> (FrameHeader, Vec<u8>) {
        let mut bytes = [0u8; 1600];
        let (len, _) = socket.recv_from(&mut bytes).unwrap();
        let wire = bytes[..len].to_vec();
        (FrameHeader::parse(&wire).unwrap(), wire)
    }

    fn handshake(
        lab: &mut LocalhostLab,
        socket: &UdpSocket,
        sid: u64,
        secret: Option<&[u8]>,
        key: Option<&SigningKey>,
        nonce: Option<[u8; 16]>,
    ) {
        let wire = if let Some(nonce) = nonce {
            handshake_wire_with_nonce(sid, secret, key, nonce)
        } else {
            handshake_wire(sid, secret, key)
        };
        socket.send_to(&wire, lab.local_addr()).unwrap();
        lab.pump_once();
        let (header, reply) = recv(socket);
        assert_eq!(header.frame_type, FrameType::HandshakeAck);
        assert_eq!(reply[HEADER_WIRE_SIZE + 8], 1);
        assert!(lab.server.borrow().is_ip_forwarding_authorized(sid));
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

    fn client_wire(
        lab: &LocalhostLab,
        sid: u64,
        kind: FrameType,
        packet: &[u8],
        packet_seq: u64,
        stream_seq: u64,
        message_id: u32,
    ) -> Vec<u8> {
        let cipher = lab.server.borrow().sessions[&sid].c2r.clone();
        let header = FrameHeader {
            magic: MAGIC,
            version: VERSION,
            frame_type: kind,
            flags: FLAG_ENCRYPTED,
            path_id: 1,
            fragment_index: 0,
            fragment_count: 1,
            session_id: sid,
            packet_sequence: packet_seq,
            stream_sequence: stream_seq,
            message_id,
            payload_length: 0,
            reserved: 0,
        };
        cipher.seal_frame(&header, packet).unwrap()
    }

    fn send_data(
        lab: &mut LocalhostLab,
        socket: &UdpSocket,
        sid: u64,
        packet: &[u8],
        packet_seq: u64,
        stream_seq: u64,
    ) -> (FrameHeader, Vec<u8>) {
        let wire = client_wire(
            lab,
            sid,
            FrameType::Data,
            packet,
            packet_seq,
            stream_seq,
            stream_seq as u32,
        );
        socket.send_to(&wire, lab.local_addr()).unwrap();
        lab.pump_once();
        let (ack_header, ack_wire) = recv(socket);
        assert_eq!(ack_header.frame_type, FrameType::Ack);
        assert_eq!(ack_header.session_id, sid);
        let r2c_cipher = lab.server.borrow().sessions[&sid].r2c.clone();
        let (_, ack_payload) = r2c_cipher.open_frame(&ack_wire).unwrap();
        assert_eq!(
            u64::from_be_bytes(ack_payload[0..8].try_into().unwrap()),
            packet_seq
        );
        let (data_header, data_wire) = recv(socket);
        assert_eq!(data_header.frame_type, FrameType::Data);
        assert_eq!(data_header.session_id, sid);
        (data_header, r2c_cipher.open_frame(&data_wire).unwrap().1)
    }

    fn ack_data(
        lab: &mut LocalhostLab,
        socket: &UdpSocket,
        sid: u64,
        data: &FrameHeader,
        client_seq: u64,
    ) {
        let payload = encode_ack_payload(
            data.packet_sequence,
            data.stream_sequence,
            data.stream_sequence,
            data.path_id,
            0,
        );
        let wire = client_wire(
            lab,
            sid,
            FrameType::Ack,
            &payload,
            client_seq,
            data.packet_sequence,
            0,
        );
        socket.send_to(&wire, lab.local_addr()).unwrap();
        lab.pump_once();
        assert_eq!(
            lab.server.borrow().sessions[&sid]
                .r2c_transport
                .pending_count(),
            0
        );
    }

    #[cfg(target_os = "linux")]
    fn namespace_ip(args: &[&str]) {
        assert!(Command::new("ip").args(args).status().unwrap().success());
    }

    #[cfg(target_os = "linux")]
    fn internet_checksum(bytes: &[u8]) -> u16 {
        let mut sum = 0u32;
        for chunk in bytes.chunks(2) {
            sum += u32::from(u16::from_be_bytes([chunk[0], *chunk.get(1).unwrap_or(&0)]));
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    #[cfg(target_os = "linux")]
    fn namespace_udp_packet(payload: &[u8]) -> Vec<u8> {
        let len = 20 + 8 + payload.len();
        let mut packet = vec![0u8; len];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&FIRST_V4);
        packet[16..20].copy_from_slice(&[10, 77, 0, 1]);
        let checksum = internet_checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        packet[20..22].copy_from_slice(&12345u16.to_be_bytes());
        packet[22..24].copy_from_slice(&43991u16.to_be_bytes());
        packet[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        packet[28..].copy_from_slice(payload);
        packet
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires explicit opt-in, root, and a disposable Linux network namespace"]
    fn namespace_real_udp_tun_udp_round_trip_and_revocation() {
        assert_eq!(
            std::env::var("MULTIFLOW_ALLOW_PRIVILEGED_NAMESPACE_TEST").as_deref(),
            Ok("YES")
        );
        let mut cfg = config(vec![assignment(FIRST, FIRST_V4, None)]);
        cfg.tun = Some(TunConfig {
            name: "mf_relay_lab".into(),
            mtu: 1280,
        });
        cfg.localhost_packet_lab.as_mut().unwrap().linux_tun_worker = true;
        let mut lab = LocalhostLab::new(cfg, signing_key(), Some(psk())).unwrap();
        namespace_ip(&["link", "set", "dev", "mf_relay_lab", "mtu", "1280"]);
        namespace_ip(&["addr", "add", "10.77.0.1/32", "dev", "mf_relay_lab"]);
        namespace_ip(&["link", "set", "dev", "mf_relay_lab", "up"]);
        namespace_ip(&["route", "add", "10.77.0.2/32", "dev", "mf_relay_lab"]);

        let inner = UdpSocket::bind("10.77.0.1:43991").unwrap();
        inner
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let outer = client();
        handshake(&mut lab, &outer, FIRST, Some(&psk()), None, None);
        let payload = b"rust-tun-request";
        let frame = client_wire(
            &lab,
            FIRST,
            FrameType::Data,
            &namespace_udp_packet(payload),
            1,
            1,
            1,
        );
        outer.send_to(&frame, lab.local_addr()).unwrap();
        lab.pump_once();
        assert_eq!(recv(&outer).0.frame_type, FrameType::Ack);
        let mut received = [0u8; 1280];
        let (len, peer) = inner.recv_from(&mut received).unwrap();
        assert_eq!(&received[..len], payload);
        inner.send_to(b"rust-tun-response", peer).unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        let (header, wire) = loop {
            assert!(
                Instant::now() < deadline,
                "real TUN return packet was absent"
            );
            lab.pump_once();
            if let Ok((len, _)) = outer.recv_from(&mut received) {
                let wire = received[..len].to_vec();
                let header = FrameHeader::parse(&wire).unwrap();
                if header.frame_type == FrameType::Data {
                    break (header, wire);
                }
            }
        };
        let (_, packet) = lab.server.borrow().sessions[&FIRST]
            .r2c
            .open_frame(&wire)
            .unwrap();
        assert_eq!(&packet[12..16], &[10, 77, 0, 1]);
        assert_eq!(&packet[16..20], &FIRST_V4);
        assert!(packet.ends_with(b"rust-tun-response"));
        ack_data(&mut lab, &outer, FIRST, &header, 2);

        let close = client_wire(
            &lab,
            FIRST,
            FrameType::Control,
            &[0, 1, 0, 0, 0, 0, 0, 0],
            3,
            0,
            0,
        );
        outer.send_to(&close, lab.local_addr()).unwrap();
        lab.pump_once();
        assert_eq!(recv(&outer).0.frame_type, FrameType::Ack);
        assert!(lab.terminated);
        assert!(lab.grants.borrow().is_empty());
        assert!(!Command::new("ip")
            .args(["link", "show", "dev", "mf_relay_lab"])
            .status()
            .unwrap()
            .success());
    }

    #[test]
    fn loopback_udp_round_trip_ipv4_ipv6_and_client_ack() {
        let mut lab = LocalhostLab::new(
            config(vec![assignment(FIRST, FIRST_V4, None)]),
            signing_key(),
            Some(psk()),
        )
        .unwrap();
        let socket = client();
        handshake(&mut lab, &socket, FIRST, Some(&psk()), None, None);
        for (index, packet) in [ipv4(FIRST_V4, REMOTE_V4), ipv6(FIRST_V6, REMOTE_V6)]
            .iter()
            .enumerate()
        {
            let client_seq = index as u64 * 2 + 1;
            let (header, echoed) = send_data(
                &mut lab,
                &socket,
                FIRST,
                packet,
                client_seq,
                index as u64 + 1,
            );
            assert_eq!(header.fragment_count, 1);
            assert_eq!(header.stream_sequence, index as u64 + 1);
            let mut expected = packet.clone();
            match expected[0] >> 4 {
                4 => {
                    expected[12..16].copy_from_slice(&REMOTE_V4);
                    expected[16..20].copy_from_slice(&FIRST_V4);
                }
                6 => {
                    expected[8..24].copy_from_slice(&REMOTE_V6);
                    expected[24..40].copy_from_slice(&FIRST_V6);
                }
                _ => unreachable!(),
            }
            assert_eq!(echoed, expected);
            ack_data(&mut lab, &socket, FIRST, &header, client_seq + 1);
        }
    }

    #[test]
    fn loopback_udp_mock_channel_tun_round_trip_and_revocation() {
        let mut cfg = config(vec![assignment(FIRST, FIRST_V4, None)]);
        cfg.localhost_packet_lab.as_mut().unwrap().mock_tun_worker = true;
        let mut lab = LocalhostLab::new(cfg, signing_key(), Some(psk())).unwrap();
        let socket = client();
        handshake(&mut lab, &socket, FIRST, Some(&psk()), None, None);
        for (index, packet) in [ipv4(FIRST_V4, REMOTE_V4), ipv6(FIRST_V6, REMOTE_V6)]
            .iter()
            .enumerate()
        {
            let seq = index as u64 * 2 + 1;
            let wire = client_wire(
                &lab,
                FIRST,
                FrameType::Data,
                packet,
                seq,
                index as u64 + 1,
                index as u32 + 1,
            );
            socket.send_to(&wire, lab.local_addr()).unwrap();
            lab.pump_once();
            assert_eq!(recv(&socket).0.frame_type, FrameType::Ack);
            let mut response = None;
            for _ in 0..20 {
                lab.pump_once();
                let mut bytes = [0u8; 1600];
                if let Ok((len, _)) = socket.recv_from(&mut bytes) {
                    response = Some(bytes[..len].to_vec());
                    break;
                }
            }
            let response = response.expect("mock worker did not return IP packet");
            let header = FrameHeader::parse(&response).unwrap();
            assert_eq!(header.frame_type, FrameType::Data);
            assert_eq!(header.session_id, FIRST);
            let plaintext = lab.server.borrow().sessions[&FIRST]
                .r2c
                .open_frame(&response)
                .unwrap()
                .1;
            assert_eq!(plaintext[0] >> 4, packet[0] >> 4);
            match plaintext[0] >> 4 {
                4 => assert_eq!(plaintext[16..20], FIRST_V4),
                6 => assert_eq!(plaintext[24..40], FIRST_V6),
                _ => unreachable!(),
            }
            ack_data(&mut lab, &socket, FIRST, &header, seq + 1);
        }
        let close = client_wire(
            &lab,
            FIRST,
            FrameType::Control,
            &[0, 1, 0, 0, 0, 0, 0, 0],
            5,
            0,
            0,
        );
        socket.send_to(&close, lab.local_addr()).unwrap();
        lab.pump_once();
        assert_eq!(recv(&socket).0.frame_type, FrameType::Ack);
        assert!(!lab.grants.borrow().contains_key(&FIRST));
        assert_eq!(lab.bridge.queued_packets(), 0);
        lab.cancel();
        assert!(lab.bridge.is_cancelled());
    }

    #[test]
    fn loopback_udp_mock_worker_rejects_wrong_psk_spoof_replay_and_tamper() {
        let mut cfg = config(vec![assignment(FIRST, FIRST_V4, None)]);
        cfg.localhost_packet_lab.as_mut().unwrap().mock_tun_worker = true;
        let mut lab = LocalhostLab::new(cfg, signing_key(), Some(psk())).unwrap();
        let socket = client();
        let bad = handshake_wire(FIRST, Some(&[0x22; 32]), None);
        socket.send_to(&bad, lab.local_addr()).unwrap();
        lab.pump_once();
        assert_ne!(recv(&socket).1[HEADER_WIRE_SIZE + 8], 1);
        assert!(!lab.grants.borrow().contains_key(&FIRST));
        handshake(
            &mut lab,
            &socket,
            FIRST,
            Some(&psk()),
            None,
            Some([0x88; 16]),
        );

        let spoof = client_wire(
            &lab,
            FIRST,
            FrameType::Data,
            &ipv4(SECOND_V4, REMOTE_V4),
            1,
            1,
            1,
        );
        socket.send_to(&spoof, lab.local_addr()).unwrap();
        lab.pump_once();
        assert_eq!(recv(&socket).0.frame_type, FrameType::Ack);
        socket.send_to(&spoof, lab.local_addr()).unwrap();
        lab.pump_once();
        assert!(socket.recv_from(&mut [0u8; 1600]).is_err());

        let mut tampered = client_wire(
            &lab,
            FIRST,
            FrameType::Data,
            &ipv4(FIRST_V4, REMOTE_V4),
            2,
            2,
            2,
        );
        *tampered.last_mut().unwrap() ^= 1;
        socket.send_to(&tampered, lab.local_addr()).unwrap();
        lab.pump_once();
        assert!(socket.recv_from(&mut [0u8; 1600]).is_err());
        assert_eq!(lab.bridge.queued_packets(), 0);
        assert_eq!(
            lab.server.borrow().sessions[&FIRST]
                .r2c_transport
                .pending_count(),
            0
        );
        lab.cancel();
    }

    #[test]
    fn loopback_dynamic_psk_owner_accepts_random_session_and_releases_on_close() {
        let mut owner = assignment(FIRST, FIRST_V4, None);
        owner.session_id = None; // Swift TransportClient chooses a random session ID.
        let mut lab = LocalhostLab::new(config(vec![owner]), signing_key(), Some(psk())).unwrap();
        let first_socket = client();
        let second_socket = client();
        let first_id = 0xa1b2c3d4;
        let second_id = 0xa1b2c3d5;
        handshake(&mut lab, &first_socket, first_id, Some(&psk()), None, None);
        let (_header, echoed) = send_data(
            &mut lab,
            &first_socket,
            first_id,
            &ipv4(FIRST_V4, REMOTE_V4),
            1,
            1,
        );
        assert_eq!(echoed[16..20], FIRST_V4);
        let contender = handshake_wire(second_id, Some(&psk()), None);
        second_socket.send_to(&contender, lab.local_addr()).unwrap();
        lab.pump_once();
        assert!(second_socket.recv_from(&mut [0u8; 1600]).is_err());
        assert!(!lab.server.borrow().sessions.contains_key(&second_id));
        let close = client_wire(
            &lab,
            first_id,
            FrameType::Control,
            &[0, 1, 0, 0, 0, 0, 0, 0],
            2,
            0,
            0,
        );
        first_socket.send_to(&close, lab.local_addr()).unwrap();
        lab.pump_once();
        assert_eq!(recv(&first_socket).0.frame_type, FrameType::Ack);
        assert!(!lab.grants.borrow().contains_key(&first_id));
        handshake(
            &mut lab,
            &second_socket,
            second_id,
            Some(&psk()),
            None,
            Some([0x93; 16]),
        );
        assert!(lab.grants.borrow().contains_key(&second_id));
    }

    #[test]
    fn loopback_udp_rejects_spoof_replay_tamper_and_wrong_session() {
        let mut lab = LocalhostLab::new(
            config(vec![assignment(FIRST, FIRST_V4, None)]),
            signing_key(),
            Some(psk()),
        )
        .unwrap();
        let socket = client();
        handshake(&mut lab, &socket, FIRST, Some(&psk()), None, None);
        let spoof = client_wire(
            &lab,
            FIRST,
            FrameType::Data,
            &ipv4(SECOND_V4, REMOTE_V4),
            1,
            1,
            1,
        );
        socket.send_to(&spoof, lab.local_addr()).unwrap();
        lab.pump_once();
        assert_eq!(recv(&socket).0.frame_type, FrameType::Ack);
        assert!(socket.recv_from(&mut [0u8; 1600]).is_err());
        socket.send_to(&spoof, lab.local_addr()).unwrap();
        lab.pump_once();
        assert!(socket.recv_from(&mut [0u8; 1600]).is_err());
        let mut tampered = client_wire(
            &lab,
            FIRST,
            FrameType::Data,
            &ipv4(FIRST_V4, REMOTE_V4),
            2,
            2,
            2,
        );
        *tampered.last_mut().unwrap() ^= 1;
        socket.send_to(&tampered, lab.local_addr()).unwrap();
        lab.pump_once();
        assert!(socket.recv_from(&mut [0u8; 1600]).is_err());
        let mut wrong_session = client_wire(
            &lab,
            FIRST,
            FrameType::Data,
            &ipv4(FIRST_V4, REMOTE_V4),
            3,
            3,
            3,
        );
        wrong_session[8..16].copy_from_slice(&(FIRST + 99).to_be_bytes());
        socket.send_to(&wrong_session, lab.local_addr()).unwrap();
        lab.pump_once();
        assert!(socket.recv_from(&mut [0u8; 1600]).is_err());
        let mut malformed = ipv4(FIRST_V4, REMOTE_V4);
        malformed[2..4].copy_from_slice(&25u16.to_be_bytes());
        let malformed_wire = client_wire(&lab, FIRST, FrameType::Data, &malformed, 4, 2, 4);
        socket.send_to(&malformed_wire, lab.local_addr()).unwrap();
        lab.pump_once();
        assert_eq!(recv(&socket).0.frame_type, FrameType::Ack);
        assert!(socket.recv_from(&mut [0u8; 1600]).is_err());
    }

    #[test]
    fn loopback_udp_bad_ack_does_not_retire_and_close_releases_owner() {
        let mut lab = LocalhostLab::new(
            config(vec![assignment(FIRST, FIRST_V4, None)]),
            signing_key(),
            Some(psk()),
        )
        .unwrap();
        let socket = client();
        handshake(&mut lab, &socket, FIRST, Some(&psk()), None, None);
        let (data, _) = send_data(&mut lab, &socket, FIRST, &ipv4(FIRST_V4, REMOTE_V4), 1, 1);
        let mut bad = encode_ack_payload(
            data.packet_sequence,
            data.stream_sequence + 1,
            0,
            data.path_id,
            0,
        );
        let bad_wire = client_wire(
            &lab,
            FIRST,
            FrameType::Ack,
            &bad,
            2,
            data.packet_sequence,
            0,
        );
        socket.send_to(&bad_wire, lab.local_addr()).unwrap();
        lab.pump_once();
        assert_eq!(
            lab.server.borrow().sessions[&FIRST]
                .r2c_transport
                .pending_count(),
            1
        );
        bad[8..16].copy_from_slice(&data.stream_sequence.to_be_bytes());
        let good_wire = client_wire(
            &lab,
            FIRST,
            FrameType::Ack,
            &bad,
            3,
            data.packet_sequence,
            0,
        );
        socket.send_to(&good_wire, lab.local_addr()).unwrap();
        lab.pump_once();
        assert_eq!(
            lab.server.borrow().sessions[&FIRST]
                .r2c_transport
                .pending_count(),
            0
        );
        let close = client_wire(
            &lab,
            FIRST,
            FrameType::Control,
            &[0, 1, 0, 0, 0, 0, 0, 0],
            4,
            0,
            0,
        );
        socket.send_to(&close, lab.local_addr()).unwrap();
        lab.pump_once();
        assert_eq!(recv(&socket).0.frame_type, FrameType::Ack);
        assert!(!lab.server.borrow().sessions.contains_key(&FIRST));
        handshake(
            &mut lab,
            &socket,
            FIRST,
            Some(&psk()),
            None,
            Some([0x44; 16]),
        );
        assert!(lab.server.borrow().sessions[&FIRST]
            .r2c_transport
            .grant
            .is_some());
    }

    #[test]
    fn loopback_udp_retries_with_fresh_sequence_and_expires_without_ack() {
        let mut lab = LocalhostLab::new(
            config(vec![assignment(FIRST, FIRST_V4, None)]),
            signing_key(),
            Some(psk()),
        )
        .unwrap();
        let socket = client();
        handshake(&mut lab, &socket, FIRST, Some(&psk()), None, None);
        let (first, _) = send_data(&mut lab, &socket, FIRST, &ipv4(FIRST_V4, REMOTE_V4), 1, 1);
        let clock = Instant::now();
        lab.retry_due(clock + crate::r2c_transport::RETRY_AFTER);
        let (retry_header, retry_wire) = recv(&socket);
        assert_eq!(retry_header.frame_type, FrameType::Data);
        assert!(retry_header.packet_sequence > first.packet_sequence);
        assert_eq!(retry_header.stream_sequence, first.stream_sequence);
        assert_eq!(retry_header.message_id, first.message_id);
        let cipher = lab.server.borrow().sessions[&FIRST].r2c.clone();
        assert_eq!(cipher.open_frame(&retry_wire).unwrap().1[16..20], FIRST_V4);
        ack_data(&mut lab, &socket, FIRST, &retry_header, 2);
        lab.retry_due(clock + crate::r2c_transport::RETRY_AFTER * 2);
        assert!(socket.recv_from(&mut [0u8; 1600]).is_err());

        let (_second, _) = send_data(&mut lab, &socket, FIRST, &ipv4(FIRST_V4, REMOTE_V4), 3, 2);
        let later = Instant::now();
        for count in 1..=crate::r2c_transport::MAX_RETRIES {
            lab.retry_due(later + crate::r2c_transport::RETRY_AFTER * u32::from(count));
            assert_eq!(recv(&socket).0.frame_type, FrameType::Data);
        }
        lab.retry_due(
            later
                + crate::r2c_transport::RETRY_AFTER
                    * u32::from(crate::r2c_transport::MAX_RETRIES + 1),
        );
        assert_eq!(
            lab.server.borrow().sessions[&FIRST]
                .r2c_transport
                .pending_count(),
            0
        );
    }

    #[test]
    fn loopback_udp_send_failure_aborts_pending_and_cancels_bridge() {
        let mut lab = LocalhostLab::new(
            config(vec![assignment(FIRST, FIRST_V4, None)]),
            signing_key(),
            Some(psk()),
        )
        .unwrap();
        let socket = client();
        handshake(&mut lab, &socket, FIRST, Some(&psk()), None, None);
        lab.server
            .borrow_mut()
            .sessions
            .get_mut(&FIRST)
            .unwrap()
            .observed_paths
            .get_mut(&1)
            .unwrap()
            .peer = "[::1]:40000".parse().unwrap();
        lab.bridge
            .enqueue_client_packet(FIRST, ipv4(FIRST_V4, REMOTE_V4))
            .unwrap();
        lab.accept_packets(Vec::new());
        assert!(lab.bridge.is_cancelled());
        assert_eq!(lab.failed_sends, 1);
        assert_eq!(lab.bridge.queued_packets(), 0);
        assert_eq!(
            lab.server.borrow().sessions[&FIRST]
                .r2c_transport
                .pending_count(),
            0
        );
        assert!(lab.server.borrow().sessions[&FIRST]
            .r2c_transport
            .grant
            .is_none());
    }

    #[test]
    fn real_mode_retry_socket_failure_stops_worker_and_clears_grant() {
        let mut cfg = config(vec![assignment(FIRST, FIRST_V4, None)]);
        cfg.localhost_packet_lab.as_mut().unwrap().mock_tun_worker = true;
        let mut lab = LocalhostLab::new(cfg, signing_key(), Some(psk())).unwrap();
        lab.real_tun = true; // Test real-mode lifecycle with deterministic mock device I/O.
        let socket = client();
        handshake(&mut lab, &socket, FIRST, Some(&psk()), None, None);
        lab.server
            .borrow_mut()
            .prepare_r2c_packet(FIRST, &ipv4(REMOTE_V4, FIRST_V4), Instant::now())
            .unwrap();
        assert_eq!(
            lab.server.borrow().sessions[&FIRST]
                .r2c_transport
                .pending_count(),
            1
        );
        // An IPv4-bound UDP socket cannot send to this IPv6 peer.
        lab.server
            .borrow_mut()
            .sessions
            .get_mut(&FIRST)
            .unwrap()
            .observed_paths
            .get_mut(&1)
            .unwrap()
            .peer = "[::1]:40000".parse().unwrap();
        lab.retry_due(Instant::now() + crate::r2c_transport::RETRY_AFTER);
        assert_eq!(lab.failed_sends, 1);
        assert!(lab.terminated);
        assert!(lab.bridge.is_cancelled());
        assert!(lab.grants.borrow().is_empty());
        assert_eq!(
            lab.server.borrow().sessions[&FIRST]
                .r2c_transport
                .pending_count(),
            0
        );
    }

    #[test]
    fn loopback_lab_config_rejects_public_bind_tun_and_conflicting_owners() {
        let base = config(vec![assignment(FIRST, FIRST_V4, None)]);
        let mut public = base.clone();
        public.bind_address = "0.0.0.0:0".into();
        assert!(LocalhostLab::new(public, signing_key(), Some(psk())).is_err());
        let mut tun = base.clone();
        tun.tun = Some(crate::tun::TunConfig {
            name: "mf0".into(),
            mtu: 1280,
        });
        assert!(LocalhostLab::new(tun, signing_key(), Some(psk())).is_err());
        let mut no_auth = base.clone();
        no_auth.ip_forwarding_authorization = ForwardingAuthPolicy::Disabled;
        assert!(LocalhostLab::new(no_auth, signing_key(), Some(psk())).is_err());
        assert!(LocalhostLab::new(base.clone(), signing_key(), None).is_err());
        let mut invalid_address = base.clone();
        invalid_address
            .localhost_packet_lab
            .as_mut()
            .unwrap()
            .assignments[0]
            .ipv4 = Some(Ipv4Addr::UNSPECIFIED);
        assert!(LocalhostLab::new(invalid_address, signing_key(), Some(psk())).is_err());
        let mut inline_secret = base.clone();
        inline_secret.psk_hex = Some("00".repeat(32));
        assert!(LocalhostLab::new(inline_secret, signing_key(), Some(psk())).is_err());
        let mut duplicate = base;
        duplicate
            .localhost_packet_lab
            .as_mut()
            .unwrap()
            .assignments
            .push(assignment(SECOND, FIRST_V4, None));
        assert!(LocalhostLab::new(duplicate, signing_key(), Some(psk())).is_err());
    }

    #[test]
    fn real_tun_lab_requires_explicit_single_owner_and_loopback() {
        let mut config = config(vec![assignment(FIRST, FIRST_V4, None)]);
        config.tun = Some(TunConfig {
            name: "mf_lab".into(),
            mtu: 1280,
        });
        config
            .localhost_packet_lab
            .as_mut()
            .unwrap()
            .linux_tun_worker = true;
        assert_eq!(
            config
                .localhost_packet_lab
                .as_ref()
                .unwrap()
                .validate(&config)
                .is_ok(),
            cfg!(target_os = "linux")
        );
        let mut public = config.clone();
        public.bind_address = "0.0.0.0:0".into();
        assert!(public
            .localhost_packet_lab
            .as_ref()
            .unwrap()
            .validate(&public)
            .is_err());
        let mut conflicting = config.clone();
        conflicting
            .localhost_packet_lab
            .as_mut()
            .unwrap()
            .mock_tun_worker = true;
        assert!(conflicting
            .localhost_packet_lab
            .as_ref()
            .unwrap()
            .validate(&conflicting)
            .is_err());
        let mut dynamic = config.clone();
        dynamic.localhost_packet_lab.as_mut().unwrap().assignments[0].session_id = None;
        assert!(dynamic
            .localhost_packet_lab
            .as_ref()
            .unwrap()
            .validate(&dynamic)
            .is_err());
        let mut multiple = config.clone();
        multiple
            .localhost_packet_lab
            .as_mut()
            .unwrap()
            .assignments
            .push(assignment(SECOND, SECOND_V4, None));
        assert!(multiple
            .localhost_packet_lab
            .as_ref()
            .unwrap()
            .validate(&multiple)
            .is_err());
    }

    #[test]
    fn mock_worker_real_lifecycle_stops_before_address_reassignment() {
        let mut cfg = config(vec![assignment(FIRST, FIRST_V4, None)]);
        cfg.localhost_packet_lab.as_mut().unwrap().mock_tun_worker = true;
        let mut lab = LocalhostLab::new(cfg, signing_key(), Some(psk())).unwrap();
        lab.real_tun = true; // Exercise the real adapter's revocation lifecycle on mock I/O.
        let socket = client();
        handshake(&mut lab, &socket, FIRST, Some(&psk()), None, None);
        lab.bridge
            .enqueue_client_packet(FIRST, ipv4(FIRST_V4, REMOTE_V4))
            .unwrap();
        assert_eq!(lab.bridge.queued_packets(), 1);

        let close = client_wire(
            &lab,
            FIRST,
            FrameType::Control,
            &[0, 1, 0, 0, 0, 0, 0, 0],
            1,
            0,
            0,
        );
        socket.send_to(&close, lab.local_addr()).unwrap();
        lab.pump_once();
        assert_eq!(recv(&socket).0.frame_type, FrameType::Ack);
        assert!(lab.terminated);
        assert!(lab.bridge.is_cancelled());
        assert_eq!(lab.bridge.queued_packets(), 0);
        assert!(lab.grants.borrow().is_empty());
        assert!(lab.bridge.authorize_session(FIRST).is_err());
    }

    #[test]
    fn loopback_lab_isolates_two_allowlisted_sessions_and_bounds_queues() {
        let first_key = SigningKey::from_bytes(&[0x71; 32]);
        let second_key = SigningKey::from_bytes(&[0x72; 32]);
        let mut first_owner = assignment(FIRST, FIRST_V4, Some(&first_key));
        first_owner.session_id = None;
        let mut second_owner = assignment(SECOND, SECOND_V4, Some(&second_key));
        second_owner.session_id = None;
        let mut config = config(vec![first_owner, second_owner]);
        config.allowed_client_pubkeys_hex = vec![
            encode_hex(&first_key.verifying_key().to_bytes()),
            encode_hex(&second_key.verifying_key().to_bytes()),
        ];
        config
            .localhost_packet_lab
            .as_mut()
            .unwrap()
            .max_queue_packets = 1;
        let mut lab = LocalhostLab::new(config, signing_key(), None).unwrap();
        let first_socket = client();
        let second_socket = client();
        handshake(&mut lab, &first_socket, FIRST, None, Some(&first_key), None);
        handshake(
            &mut lab,
            &second_socket,
            SECOND,
            None,
            Some(&second_key),
            None,
        );
        let spoof = client_wire(
            &lab,
            FIRST,
            FrameType::Data,
            &ipv4(SECOND_V4, REMOTE_V4),
            1,
            1,
            1,
        );
        first_socket.send_to(&spoof, lab.local_addr()).unwrap();
        lab.pump_once();
        assert_eq!(recv(&first_socket).0.frame_type, FrameType::Ack);
        assert!(first_socket.recv_from(&mut [0u8; 1600]).is_err());
        let (header, echoed) = send_data(
            &mut lab,
            &second_socket,
            SECOND,
            &ipv4(SECOND_V4, REMOTE_V4),
            1,
            1,
        );
        assert_eq!(echoed[16..20], SECOND_V4);
        let first_cipher: CipherContext = lab.server.borrow().sessions[&FIRST].r2c.clone();
        let second_cipher = lab.server.borrow().sessions[&SECOND].r2c.clone();
        assert_ne!(first_cipher.key, second_cipher.key);
        assert_eq!(header.session_id, SECOND);
        let forged_payload = encode_ack_payload(
            header.packet_sequence,
            header.stream_sequence,
            header.stream_sequence,
            header.path_id,
            0,
        );
        let mut forged_ack = client_wire(
            &lab,
            FIRST,
            FrameType::Ack,
            &forged_payload,
            2,
            header.packet_sequence,
            0,
        );
        forged_ack[8..16].copy_from_slice(&SECOND.to_be_bytes());
        first_socket.send_to(&forged_ack, lab.local_addr()).unwrap();
        lab.pump_once();
        assert_eq!(
            lab.server.borrow().sessions[&SECOND]
                .r2c_transport
                .pending_count(),
            1
        );
        ack_data(&mut lab, &second_socket, SECOND, &header, 2);
        let first_packet = ipv4(FIRST_V4, REMOTE_V4);
        assert!(lab
            .bridge
            .enqueue_client_packet(FIRST, first_packet.clone())
            .is_ok());
        assert!(matches!(
            lab.bridge
                .enqueue_client_packet(FIRST, first_packet.clone()),
            Err(crate::packet_forwarder::ForwardError::QueueFull)
        ));
        assert_eq!(lab.bridge.queued_packets(), 1);
        assert!(lab.bridge.queued_bytes() <= MAX_LAB_QUEUE_BYTES);
        lab.accept_packets(Vec::new());
        lab.cancel();
        assert_eq!(lab.bridge.queued_packets(), 0);
        assert!(lab
            .server
            .borrow()
            .sessions
            .values()
            .all(|session| session.r2c_transport.grant.is_none()));
        assert!(matches!(
            lab.bridge
                .enqueue_client_packet(SECOND, ipv4(SECOND_V4, REMOTE_V4)),
            Err(crate::packet_forwarder::ForwardError::Cancelled)
        ));
    }
}
