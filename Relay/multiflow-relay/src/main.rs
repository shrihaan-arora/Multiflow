mod localhost_lab;
mod packet_forwarder;
mod protocol;
mod r2c_transport;
mod reassembly;
mod replay;
mod tun;
mod tun_worker;

use crate::packet_forwarder::ForwardingAuthPolicy;
use crate::protocol::{
    build_signed_handshake_ack, encode_ack_payload, encode_unencrypted_handshake, fingerprint_hex,
    verify_client_signature, verify_psk_mac, CipherContext, FrameHeader, FrameType, HandshakeInit,
    HandshakeStatusCode, CONTROL_PAYLOAD_SIZE, HEARTBEAT_PAYLOAD_SIZE, MAX_TARGET_DATAGRAM_BYTES,
};
use crate::r2c_transport::{AddressGrant, OutboundFrame, R2cError, R2cTransport, PATH_MAX_AGE};
use crate::reassembly::ReassemblyBuffer;
use crate::replay::ReplayWindow;
use ed25519_dalek::SigningKey;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::env;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
struct RelayConfig {
    bind_address: String,
    identity_key_file: Option<String>,
    psk_file: Option<String>,
    identity_key_hex: Option<String>,
    psk_hex: Option<String>,
    require_psk: bool,
    require_client_signature: bool,
    allowed_client_pubkeys_hex: Vec<String>,
    max_active_sessions: usize,
    session_timeout_seconds: u64,
    handshake_skew_seconds: u64,
    max_handshakes_per_ip_per_minute: u32,
    max_reorder_window_frames: usize,
    max_buffered_bytes_per_session: usize,
    reorder_timeout_ms: u64,
    metrics_interval_seconds: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    tun: Option<tun::TunConfig>,
    #[serde(skip_serializing_if = "ForwardingAuthPolicy::is_disabled")]
    ip_forwarding_authorization: ForwardingAuthPolicy,
    #[serde(skip_serializing_if = "Option::is_none")]
    localhost_packet_lab: Option<localhost_lab::LabConfig>,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            bind_address: "127.0.0.1:5895".to_string(),
            identity_key_file: None,
            psk_file: None,
            identity_key_hex: None,
            psk_hex: None,
            require_psk: false,
            require_client_signature: false,
            allowed_client_pubkeys_hex: Vec::new(),
            max_active_sessions: 64,
            session_timeout_seconds: 60,
            handshake_skew_seconds: 300,
            max_handshakes_per_ip_per_minute: 30,
            max_reorder_window_frames: 512,
            max_buffered_bytes_per_session: 2 * 1024 * 1024,
            reorder_timeout_ms: 120,
            metrics_interval_seconds: 15,
            tun: None,
            ip_forwarding_authorization: ForwardingAuthPolicy::Disabled,
            localhost_packet_lab: None,
        }
    }
}

struct ActiveSession {
    c2r: CipherContext,
    r2c: CipherContext,
    replay_window: ReplayWindow,
    reassembly: ReassemblyBuffer,
    outgoing_packet_seq: u64,
    r2c_transport: R2cTransport,
    last_activity: Instant,
    observed_paths: HashMap<u8, ObservedPath>,
    received_frames: u64,
    invalid_frames: u64,
    replayed_frames: u64,
    reconstructed_bytes: u64,
    reconstructed_hasher: Sha256,
    ip_forwarding_authorized: bool,
}

struct ObservedPath {
    peer: SocketAddr,
    last_seen: Instant,
}

struct IpRateBucket {
    window_start: Instant,
    attempts: u32,
}

struct RelayServer {
    config: RelayConfig,
    signing_key: SigningKey,
    psk: Option<Vec<u8>>,
    allowed_client_keys: HashSet<[u8; 32]>,
    sessions: HashMap<u64, ActiveSession>,
    seen_handshakes: HashMap<[u8; 16], Instant>,
    handshake_rate: HashMap<IpAddr, IpRateBucket>,
    total_rejected_handshakes: u64,
}

impl RelayServer {
    fn new(
        config: RelayConfig,
        signing_key: SigningKey,
        psk: Option<Vec<u8>>,
    ) -> Result<Self, String> {
        let mut allowed_client_keys = HashSet::new();
        for hex_str in &config.allowed_client_pubkeys_hex {
            let bytes = decode_hex(hex_str)?;
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| "allowed_client_pubkeys_hex entry must be 32 bytes")?;
            allowed_client_keys.insert(arr);
        }
        config
            .ip_forwarding_authorization
            .validate_configuration(psk.as_deref(), allowed_client_keys.len())?;
        if let Some(lab) = &config.localhost_packet_lab {
            lab.validate(&config)?;
        }
        Ok(Self {
            config,
            signing_key,
            psk,
            allowed_client_keys,
            sessions: HashMap::new(),
            seen_handshakes: HashMap::new(),
            handshake_rate: HashMap::new(),
            total_rejected_handshakes: 0,
        })
    }

    fn log_json(&self, event: &str, details: serde_json::Value) {
        let ts_ms = unix_now_ms();
        let line = serde_json::json!({
            "ts_ms": ts_ms,
            "event": event,
            "relay_fingerprint": fingerprint_hex(&self.signing_key.verifying_key().to_bytes()),
            "details": details,
        });
        println!("{line}");
    }

    fn handle_datagram(&mut self, raw: &[u8], peer: SocketAddr) -> Option<Vec<u8>> {
        self.handle_datagram_with_sink(raw, peer, &mut |_, _| {})
    }

    /// The sink sees only complete messages from forwarding-authorized sessions
    /// after AEAD verification and replay filtering. The live loop uses a no-op.
    fn handle_datagram_with_sink(
        &mut self,
        raw: &[u8],
        peer: SocketAddr,
        sink: &mut impl FnMut(u64, Vec<u8>),
    ) -> Option<Vec<u8>> {
        let header = FrameHeader::parse(raw).ok()?;
        let now = Instant::now();

        if header.frame_type == FrameType::HandshakeInit {
            return self.handle_handshake(
                header,
                &raw[crate::protocol::HEADER_WIRE_SIZE..],
                peer,
                now,
            );
        }

        let Some(sess) = self.sessions.get_mut(&header.session_id) else {
            return None;
        };
        // A stale benchmark session may still receive its normal ACK until
        // maintenance removes it, but must never regain forwarding eligibility.
        if now.saturating_duration_since(sess.last_activity)
            > Duration::from_secs(self.config.session_timeout_seconds)
        {
            sess.ip_forwarding_authorized = false;
            sess.r2c_transport.clear();
        }

        let (dec_header, plaintext) = match sess.c2r.open_frame(raw) {
            Ok(res) => res,
            Err(_) => {
                sess.invalid_frames += 1;
                return None;
            }
        };

        if !sess
            .replay_window
            .check_and_mark(dec_header.packet_sequence)
        {
            sess.replayed_frames += 1;
            return None;
        }

        sess.last_activity = now;
        sess.received_frames += 1;
        sess.observed_paths.insert(
            dec_header.path_id,
            ObservedPath {
                peer,
                last_seen: now,
            },
        );

        let mut echoed_ts_nanos = 0u64;
        let mut close_after_ack = false;

        match dec_header.frame_type {
            FrameType::Data => {
                let emitted = sess.reassembly.insert(dec_header, plaintext, now);
                for msg in emitted {
                    sess.reconstructed_bytes += msg.len() as u64;
                    sess.reconstructed_hasher.update(&msg);
                    if sess.ip_forwarding_authorized {
                        sink(dec_header.session_id, msg);
                    }
                }
            }
            FrameType::Heartbeat => {
                if plaintext.len() == HEARTBEAT_PAYLOAD_SIZE {
                    echoed_ts_nanos = u64::from_be_bytes(plaintext[0..8].try_into().unwrap());
                }
            }
            FrameType::Control => {
                if plaintext.len() == CONTROL_PAYLOAD_SIZE {
                    let cmd = u16::from_be_bytes([plaintext[0], plaintext[1]]);
                    if cmd == 0x0001 {
                        close_after_ack = true;
                    }
                }
            }
            FrameType::Ack => {
                if sess.ip_forwarding_authorized {
                    sess.r2c_transport.accept_ack(&dec_header, &plaintext);
                    return None; // Never ACK an ACK in the opt-in forwarding transport.
                }
            }
            FrameType::HandshakeInit | FrameType::HandshakeAck => {}
        }

        let ack_pkt_seq = sess.outgoing_packet_seq.checked_add(1)?;
        sess.outgoing_packet_seq = ack_pkt_seq;
        let expected_stream = sess.reassembly.next_expected_sequence;
        let highest_contiguous = expected_stream.saturating_sub(1);
        let ack_payload = encode_ack_payload(
            dec_header.packet_sequence,
            dec_header.stream_sequence,
            highest_contiguous,
            dec_header.path_id,
            echoed_ts_nanos,
        );
        let ack_header = FrameHeader {
            magic: crate::protocol::MAGIC,
            version: crate::protocol::VERSION,
            frame_type: FrameType::Ack,
            flags: crate::protocol::FLAG_ENCRYPTED,
            path_id: dec_header.path_id,
            fragment_index: 0,
            fragment_count: 1,
            session_id: dec_header.session_id,
            packet_sequence: ack_pkt_seq,
            stream_sequence: dec_header.packet_sequence,
            message_id: 0,
            payload_length: ack_payload.len() as u16,
            reserved: 0,
        };
        let ack_wire = sess.r2c.seal_frame(&ack_header, &ack_payload).ok()?;

        if close_after_ack {
            let sid = dec_header.session_id;
            if let Some(removed) = self.sessions.remove(&sid) {
                let sha_hex: String = removed
                    .reconstructed_hasher
                    .finalize()
                    .iter()
                    .take(8)
                    .map(|b| format!("{b:02x}"))
                    .collect();
                self.log_json(
                    "session_closed",
                    serde_json::json!({
                        "session_id": sid,
                        "paths_observed": removed.observed_paths.len(),
                        "received_frames": removed.received_frames,
                        "reconstructed_bytes": removed.reconstructed_bytes,
                        "reconstructed_sha256_prefix": sha_hex,
                        "duplicates_dropped": removed.reassembly.total_duplicates_dropped,
                        "replayed_frames": removed.replayed_frames,
                        "invalid_frames": removed.invalid_frames,
                        "out_of_order": removed.reassembly.total_out_of_order,
                    }),
                );
            }
        }
        Some(ack_wire)
    }

    fn handle_handshake(
        &mut self,
        header: FrameHeader,
        payload: &[u8],
        peer: SocketAddr,
        now: Instant,
    ) -> Option<Vec<u8>> {
        if !self.check_handshake_rate(peer.ip(), now) {
            self.total_rejected_handshakes += 1;
            self.log_json(
                "handshake_rate_limited",
                serde_json::json!({ "peer": peer.ip().to_string() }),
            );
            return None;
        }

        let init = match HandshakeInit::parse(payload) {
            Ok(i) => i,
            Err(_) => {
                self.total_rejected_handshakes += 1;
                return None;
            }
        };

        let status = self.validate_handshake_init(&init, now);
        let accepted = matches!(status, HandshakeStatusCode::Ok);
        let (ack_bytes, ciphers_opt) = match build_signed_handshake_ack(
            &init,
            &self.signing_key,
            accepted,
            status,
            self.psk.as_deref(),
        ) {
            Ok(res) => res,
            Err(_) => {
                self.total_rejected_handshakes += 1;
                return None;
            }
        };

        if let (true, Some((c2r, r2c))) = (accepted, ciphers_opt) {
            // validate_handshake_init verified the configured PSK and any
            // allowlisted signature before reaching this accepted branch.
            let forwarding_authorized = self.config.ip_forwarding_authorization.permits_session(
                accepted,
                self.psk.is_some(),
                self.allowed_client_keys.contains(&init.client_identity_pub),
            );
            let sess = ActiveSession {
                c2r,
                r2c,
                replay_window: ReplayWindow::new(2048),
                reassembly: ReassemblyBuffer::new(
                    self.config.max_reorder_window_frames,
                    self.config.max_buffered_bytes_per_session,
                    self.config.reorder_timeout_ms,
                ),
                outgoing_packet_seq: 0,
                r2c_transport: R2cTransport::default(),
                last_activity: now,
                observed_paths: HashMap::from([(
                    header.path_id,
                    ObservedPath {
                        peer,
                        last_seen: now,
                    },
                )]),
                received_frames: 0,
                invalid_frames: 0,
                replayed_frames: 0,
                reconstructed_bytes: 0,
                reconstructed_hasher: Sha256::new(),
                ip_forwarding_authorized: forwarding_authorized,
            };
            self.sessions.insert(init.session_id, sess);
            self.log_json(
                "session_established",
                serde_json::json!({
                    "session_id": init.session_id,
                    "peer_ip": peer.ip().to_string(),
                    "path_id": header.path_id,
                    "active_sessions": self.sessions.len(),
                }),
            );
        } else {
            self.total_rejected_handshakes += 1;
            self.log_json(
                "handshake_rejected",
                serde_json::json!({
                    "session_id": init.session_id,
                    "peer_ip": peer.ip().to_string(),
                    "status_code": status as u8,
                }),
            );
        }

        let ack_header = FrameHeader {
            magic: crate::protocol::MAGIC,
            version: crate::protocol::VERSION,
            frame_type: FrameType::HandshakeAck,
            flags: 0,
            path_id: header.path_id,
            fragment_index: 0,
            fragment_count: 1,
            session_id: init.session_id,
            packet_sequence: 1,
            stream_sequence: 0,
            message_id: 0,
            payload_length: ack_bytes.len() as u16,
            reserved: 0,
        };
        encode_unencrypted_handshake(&ack_header, &ack_bytes).ok()
    }

    fn validate_handshake_init(
        &mut self,
        init: &HandshakeInit,
        now: Instant,
    ) -> HandshakeStatusCode {
        let now_ms = unix_now_ms();
        let skew_ms = (self.config.handshake_skew_seconds as i64) * 1000;
        if (now_ms - init.timestamp_ms).abs() > skew_ms {
            return HandshakeStatusCode::ExpiredTimestamp;
        }

        let nonce_cutoff = Duration::from_secs(self.config.handshake_skew_seconds * 2);
        self.seen_handshakes
            .retain(|_, t| now.saturating_duration_since(*t) <= nonce_cutoff);
        if self.seen_handshakes.contains_key(&init.client_nonce) {
            return HandshakeStatusCode::ReplayedNonce;
        }
        if self.seen_handshakes.len() >= 4096 {
            return HandshakeStatusCode::CapacityExceeded;
        }
        self.seen_handshakes.insert(init.client_nonce, now);

        if let Some(psk) = self.psk.as_deref() {
            if !verify_psk_mac(init, psk) {
                return HandshakeStatusCode::InvalidPsk;
            }
        } else if self.config.require_psk {
            return HandshakeStatusCode::InvalidPsk;
        }

        if self.config.require_client_signature || !self.allowed_client_keys.is_empty() {
            if !verify_client_signature(init) {
                return HandshakeStatusCode::UnauthorizedClient;
            }
            if !self.allowed_client_keys.is_empty()
                && !self.allowed_client_keys.contains(&init.client_identity_pub)
            {
                return HandshakeStatusCode::UnauthorizedClient;
            }
        } else if init.client_identity_pub != [0u8; 32] && !verify_client_signature(init) {
            return HandshakeStatusCode::UnauthorizedClient;
        }

        self.cleanup_expired_sessions(now);
        if !self.sessions.contains_key(&init.session_id)
            && self.sessions.len() >= self.config.max_active_sessions
        {
            return HandshakeStatusCode::CapacityExceeded;
        }

        HandshakeStatusCode::Ok
    }

    /// Explicit provisioner-only hook. No live code calls it or assigns addresses.
    #[allow(dead_code)]
    fn grant_forwarding_addresses(
        &mut self,
        session_id: u64,
        ipv4: Option<Ipv4Addr>,
        ipv6: Option<Ipv6Addr>,
        allowed_paths: BTreeSet<u8>,
    ) -> Result<(), R2cError> {
        if !self.is_ip_forwarding_authorized(session_id) {
            return Err(R2cError::Unauthorized);
        }
        let grant = AddressGrant::new(ipv4, ipv6, allowed_paths)?;
        if self.sessions.iter().any(|(other_id, other)| {
            *other_id != session_id
                && other.r2c_transport.grant.as_ref().is_some_and(|existing| {
                    grant.ipv4.is_some() && grant.ipv4 == existing.ipv4
                        || grant.ipv6.is_some() && grant.ipv6 == existing.ipv6
                })
        }) {
            return Err(R2cError::AddressInUse);
        }
        let session = self
            .sessions
            .get_mut(&session_id)
            .ok_or(R2cError::Unauthorized)?;
        if session.r2c_transport.pending_count() != 0 {
            return Err(R2cError::InvalidGrant);
        }
        session.r2c_transport.grant = Some(grant);
        Ok(())
    }

    /// Encrypt one owned raw IP packet. No live socket or TUN loop calls this.
    #[allow(dead_code)]
    fn prepare_r2c_packet(
        &mut self,
        session_id: u64,
        packet: &[u8],
        now: Instant,
    ) -> Result<OutboundFrame, R2cError> {
        let timeout = Duration::from_secs(self.config.session_timeout_seconds);
        let session = self
            .sessions
            .get_mut(&session_id)
            .ok_or(R2cError::Unauthorized)?;
        if !session.ip_forwarding_authorized
            || now.saturating_duration_since(session.last_activity) > timeout
        {
            session.r2c_transport.clear();
            return Err(R2cError::Unauthorized);
        }
        if session.r2c_transport.grant.is_none() {
            return Err(R2cError::NoAddressGrant);
        }
        let (path_id, peer) = eligible_return_path(session, now).ok_or(R2cError::NoEligiblePath)?;
        session.r2c_transport.encode_packet(
            &session.r2c,
            session_id,
            packet,
            path_id,
            peer,
            &mut session.outgoing_packet_seq,
            now,
        )
    }

    /// Deterministic retry driver for a future, cancellable production sender.
    #[allow(dead_code)]
    fn retry_r2c_due(
        &mut self,
        session_id: u64,
        now: Instant,
    ) -> Result<Vec<OutboundFrame>, R2cError> {
        let timeout = Duration::from_secs(self.config.session_timeout_seconds);
        let session = self
            .sessions
            .get_mut(&session_id)
            .ok_or(R2cError::Unauthorized)?;
        if !session.ip_forwarding_authorized
            || now.saturating_duration_since(session.last_activity) > timeout
        {
            session.r2c_transport.clear();
            return Err(R2cError::Unauthorized);
        }
        if session.r2c_transport.grant.is_none() {
            return Err(R2cError::NoAddressGrant);
        }
        let Some((path_id, peer)) = eligible_return_path(session, now) else {
            session.r2c_transport.drop_pending();
            return Err(R2cError::NoEligiblePath);
        };
        session.r2c_transport.retry_due(
            &session.r2c,
            session_id,
            path_id,
            peer,
            &mut session.outgoing_packet_seq,
            now,
        )
    }

    #[allow(dead_code)] // Reserved for the future production transport adapter.
    fn is_ip_forwarding_authorized(&self, session_id: u64) -> bool {
        self.sessions.get(&session_id).is_some_and(|session| {
            session.ip_forwarding_authorized
                && Instant::now().saturating_duration_since(session.last_activity)
                    <= Duration::from_secs(self.config.session_timeout_seconds)
        })
    }

    fn check_handshake_rate(&mut self, ip: IpAddr, now: Instant) -> bool {
        let bucket = self
            .handshake_rate
            .entry(ip)
            .or_insert_with(|| IpRateBucket {
                window_start: now,
                attempts: 0,
            });
        if now.saturating_duration_since(bucket.window_start) >= Duration::from_secs(60) {
            bucket.window_start = now;
            bucket.attempts = 0;
        }
        bucket.attempts += 1;
        bucket.attempts <= self.config.max_handshakes_per_ip_per_minute
    }

    fn maintenance_tick(&mut self, now: Instant) {
        self.maintenance_tick_with_sink(now, &mut |_, _| {});
    }

    fn maintenance_tick_with_sink(&mut self, now: Instant, sink: &mut impl FnMut(u64, Vec<u8>)) {
        for (session_id, sess) in &mut self.sessions {
            if now.saturating_duration_since(sess.last_activity)
                > Duration::from_secs(self.config.session_timeout_seconds)
            {
                sess.ip_forwarding_authorized = false;
                sess.r2c_transport.clear();
            }
            let emitted = sess.reassembly.flush_expired(now);
            for msg in emitted {
                sess.reconstructed_bytes += msg.len() as u64;
                sess.reconstructed_hasher.update(&msg);
                if sess.ip_forwarding_authorized {
                    sink(*session_id, msg);
                }
            }
        }
        self.cleanup_expired_sessions(now);
    }

    fn cleanup_expired_sessions(&mut self, now: Instant) {
        let timeout = Duration::from_secs(self.config.session_timeout_seconds);
        let expired_ids: Vec<u64> = self
            .sessions
            .iter()
            .filter_map(|(sid, rec)| {
                if now.saturating_duration_since(rec.last_activity) > timeout {
                    Some(*sid)
                } else {
                    None
                }
            })
            .collect();
        for sid in expired_ids {
            self.sessions.remove(&sid);
            self.log_json("session_expired", serde_json::json!({ "session_id": sid }));
        }
    }
}

fn eligible_return_path(session: &ActiveSession, now: Instant) -> Option<(u8, SocketAddr)> {
    let grant = session.r2c_transport.grant.as_ref()?;
    grant.allowed_paths.iter().find_map(|path_id| {
        let observed = session.observed_paths.get(path_id)?;
        (now.saturating_duration_since(observed.last_seen) <= PATH_MAX_AGE)
            .then_some((*path_id, observed.peer))
    })
}

fn unix_now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let trimmed = s.trim();
    if trimmed.len() % 2 != 0 {
        return Err("odd hex string length".to_string());
    }
    (0..trimmed.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&trimmed[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

fn write_protected_file(path: &Path, contents: &str) -> Result<(), String> {
    use std::io::Write;
    let mut file = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| e.to_string())?;
    file.write_all(contents.as_bytes())
        .map_err(|e| e.to_string())?;
    let perms = fs::Permissions::from_mode(0o600);
    fs::set_permissions(path, perms).map_err(|e| e.to_string())?;
    Ok(())
}

fn read_protected_hex_file(path: &Path) -> Result<Vec<u8>, String> {
    let meta = fs::metadata(path).map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
    let mode = meta.permissions().mode();
    if (mode & 0o077) != 0 {
        return Err(format!(
            "refusing to load {}: insecure file permissions {:04o}; run chmod 600",
            path.display(),
            mode & 0o777
        ));
    }
    let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
    decode_hex(&raw)
}

fn current_process_resource_usage() -> (u64, u64) {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    if rc != 0 {
        return (0, 0);
    }
    let cpu_ms = ((usage.ru_utime.tv_sec as u64 + usage.ru_stime.tv_sec as u64) * 1000)
        + ((usage.ru_utime.tv_usec as u64 + usage.ru_stime.tv_usec as u64) / 1000);
    #[cfg(target_os = "macos")]
    let rss_kb = (usage.ru_maxrss as u64) / 1024;
    #[cfg(not(target_os = "macos"))]
    let rss_kb = usage.ru_maxrss as u64;
    (rss_kb, cpu_ms)
}

fn run_keygen(out_dir: Option<PathBuf>) -> Result<(), String> {
    let mut seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut seed);
    let signing_key = SigningKey::from_bytes(&seed);
    let pub_bytes = signing_key.verifying_key().to_bytes();

    let mut psk = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut psk);

    let dir = out_dir.unwrap_or_else(|| PathBuf::from("."));
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));

    let identity_path = dir.join("identity.key");
    let psk_path = dir.join("psk.key");
    let cfg_path = dir.join("relay.json");

    write_protected_file(&identity_path, &encode_hex(&seed))?;
    write_protected_file(&psk_path, &encode_hex(&psk))?;

    let cfg = RelayConfig {
        bind_address: "127.0.0.1:5895".to_string(),
        identity_key_file: Some(identity_path.display().to_string()),
        psk_file: Some(psk_path.display().to_string()),
        identity_key_hex: None,
        psk_hex: None,
        require_psk: true,
        ..RelayConfig::default()
    };

    let cfg_json = serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())?;
    write_protected_file(&cfg_path, &cfg_json)?;

    // Print ONLY non-secret public metadata and paths (never print PSK or private seed to stdout!)
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "config_written": cfg_path.display().to_string(),
            "identity_key_file": identity_path.display().to_string(),
            "psk_file": psk_path.display().to_string(),
            "relay_identity_public_key_hex": encode_hex(&pub_bytes),
            "relay_fingerprint": fingerprint_hex(&pub_bytes),
        }))
        .unwrap()
    );
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.get(1).map(String::as_str) == Some("check-config") {
        let cfg_path = args
            .windows(2)
            .find(|w| w[0] == "--config")
            .map(|w| w[1].as_str());
        let Some(path) = cfg_path else {
            eprintln!("Usage: multiflow-relay check-config --config <path>");
            std::process::exit(2);
        };
        let body = fs::read_to_string(path).unwrap_or_else(|e| {
            eprintln!("failed to read {path}: {e}");
            std::process::exit(1);
        });
        let cfg: RelayConfig = serde_json::from_str(&body).unwrap_or_else(|e| {
            eprintln!("invalid JSON config {path}: {e}");
            std::process::exit(1);
        });
        if let Some(tun_config) = &cfg.tun {
            tun_config.validate().unwrap_or_else(|error| {
                eprintln!("TUN config error: {error}");
                std::process::exit(1);
            });
        }
        if let Some(id_f) = &cfg.identity_key_file {
            read_protected_hex_file(Path::new(id_f)).unwrap_or_else(|e| {
                eprintln!("identity_key_file error: {e}");
                std::process::exit(1);
            });
        }
        let file_psk = if let Some(psk_f) = &cfg.psk_file {
            Some(
                read_protected_hex_file(Path::new(psk_f)).unwrap_or_else(|e| {
                    eprintln!("psk_file error: {e}");
                    std::process::exit(1);
                }),
            )
        } else {
            None
        };
        if !cfg.ip_forwarding_authorization.is_disabled() {
            let configured_psk = file_psk.or_else(|| {
                cfg.psk_hex.as_ref().map(|hex| {
                    decode_hex(hex).unwrap_or_else(|e| {
                        eprintln!("psk_hex error: {e}");
                        std::process::exit(1);
                    })
                })
            });
            for key in &cfg.allowed_client_pubkeys_hex {
                let bytes = decode_hex(key).unwrap_or_else(|e| {
                    eprintln!("allowed_client_pubkeys_hex error: {e}");
                    std::process::exit(1);
                });
                if bytes.len() != 32 {
                    eprintln!("allowed_client_pubkeys_hex entry must be 32 bytes");
                    std::process::exit(1);
                }
            }
            cfg.ip_forwarding_authorization
                .validate_configuration(
                    configured_psk.as_deref(),
                    cfg.allowed_client_pubkeys_hex.len(),
                )
                .unwrap_or_else(|e| {
                    eprintln!("IP forwarding authorization error: {e}");
                    std::process::exit(1);
                });
        }
        if let Some(lab) = &cfg.localhost_packet_lab {
            lab.validate(&cfg).unwrap_or_else(|error| {
                eprintln!("localhost lab config error: {error}");
                std::process::exit(1);
            });
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "status": "ok",
                "bind_address": cfg.bind_address,
                "require_psk": cfg.require_psk,
                "max_active_sessions": cfg.max_active_sessions,
            }))
            .unwrap()
        );
        return;
    }

    if args.get(1).map(String::as_str) == Some("keygen") {
        let mut out_dir = None;
        let mut idx = 2;
        while idx < args.len() {
            if args[idx] == "--out-dir" && idx + 1 < args.len() {
                out_dir = Some(PathBuf::from(&args[idx + 1]));
                idx += 2;
            } else {
                idx += 1;
            }
        }
        if let Err(err) = run_keygen(out_dir) {
            eprintln!("keygen error: {err}");
            std::process::exit(1);
        }
        return;
    }

    if args
        .iter()
        .any(|a| a == "--psk-hex" || a.starts_with("--psk-hex="))
    {
        eprintln!("SECURITY ERROR: --psk-hex has been removed. Configure `psk_file` (0600) or pass `--psk-file <path>`.");
        std::process::exit(2);
    }

    let mut config = RelayConfig::default();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "serve" => i += 1,
            "--config" if i + 1 < args.len() => {
                let body = fs::read_to_string(&args[i + 1]).expect("failed to read config file");
                config = serde_json::from_str(&body).expect("invalid relay JSON config");
                i += 2;
            }
            "--bind" if i + 1 < args.len() => {
                config.bind_address = args[i + 1].clone();
                i += 2;
            }
            "--identity-key-file" if i + 1 < args.len() => {
                config.identity_key_file = Some(args[i + 1].clone());
                i += 2;
            }
            "--psk-file" if i + 1 < args.len() => {
                config.psk_file = Some(args[i + 1].clone());
                config.require_psk = true;
                i += 2;
            }
            "--max-sessions" if i + 1 < args.len() => {
                config.max_active_sessions = args[i + 1].parse().expect("invalid max-sessions");
                i += 2;
            }
            "--metrics-interval" if i + 1 < args.len() => {
                config.metrics_interval_seconds =
                    args[i + 1].parse().expect("invalid metrics-interval");
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }

    unsafe {
        libc::signal(libc::SIGINT, handle_signal as *const () as usize);
        libc::signal(libc::SIGTERM, handle_signal as *const () as usize);
    }

    let signing_key = if let Some(key_file) = &config.identity_key_file {
        let bytes =
            read_protected_hex_file(Path::new(key_file)).expect("failed loading identity_key_file");
        let arr: [u8; 32] = bytes.try_into().expect("identity key must be 32 bytes");
        SigningKey::from_bytes(&arr)
    } else if let Some(hex_seed) = &config.identity_key_hex {
        let bytes = decode_hex(hex_seed).expect("invalid identity_key_hex");
        let arr: [u8; 32] = bytes.try_into().expect("identity_key_hex must be 32 bytes");
        SigningKey::from_bytes(&arr)
    } else {
        let mut seed = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut seed);
        SigningKey::from_bytes(&seed)
    };

    let psk = if let Some(psk_path) = &config.psk_file {
        Some(read_protected_hex_file(Path::new(psk_path)).expect("failed loading psk_file"))
    } else {
        config
            .psk_hex
            .as_ref()
            .map(|h| decode_hex(h).expect("invalid psk_hex"))
    };

    if config.localhost_packet_lab.is_some() {
        localhost_lab::run(config, signing_key, psk);
        return;
    }

    let _tun_device = config.tun.as_ref().map(|tun_config| {
        tun::TunDevice::open(tun_config).unwrap_or_else(|error| {
            eprintln!("failed to open TUN device {}: {error}", tun_config.name);
            std::process::exit(1);
        })
    });

    let mut server =
        RelayServer::new(config.clone(), signing_key, psk).expect("failed to init server");
    let socket = UdpSocket::bind(&config.bind_address).expect("failed to bind UDP relay port");
    socket
        .set_read_timeout(Some(Duration::from_millis(50)))
        .expect("set_read_timeout failed");

    let local_addr = socket.local_addr().expect("local_addr failed");
    let pub_bytes = server.signing_key.verifying_key().to_bytes();
    server.log_json(
        "relay_listening",
        serde_json::json!({
            "bind": local_addr.to_string(),
            "relay_identity_public_key_hex": encode_hex(&pub_bytes),
            "require_psk": config.require_psk,
            "max_active_sessions": config.max_active_sessions,
        }),
    );

    if let Some(tun_config) = &config.tun {
        server.log_json(
            "tun_opened",
            serde_json::json!({ "name": tun_config.name, "mtu": tun_config.mtu, "forwarding_enabled": false }),
        );
    }

    let mut buf = [0u8; MAX_TARGET_DATAGRAM_BYTES + 64];
    let mut last_metrics = Instant::now();
    let metrics_period = Duration::from_secs(config.metrics_interval_seconds.max(1));

    while !SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
        match socket.recv_from(&mut buf) {
            Ok((len, peer)) => {
                if len <= MAX_TARGET_DATAGRAM_BYTES {
                    if let Some(reply) = server.handle_datagram(&buf[..len], peer) {
                        let _ = socket.send_to(&reply, peer);
                    }
                }
            }
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut
                    || err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => {
                server.log_json(
                    "socket_error",
                    serde_json::json!({ "error": err.to_string() }),
                );
            }
        }

        let now = Instant::now();
        server.maintenance_tick(now);
        if now.saturating_duration_since(last_metrics) >= metrics_period {
            last_metrics = now;
            let (rss_kb, cpu_ms) = current_process_resource_usage();
            server.log_json(
                "relay_metrics",
                serde_json::json!({
                    "active_sessions": server.sessions.len(),
                    "rejected_handshakes": server.total_rejected_handshakes,
                    "max_rss_kb": rss_kb,
                    "cpu_time_ms": cpu_ms,
                }),
            );
        }
    }

    let (rss_kb, cpu_ms) = current_process_resource_usage();
    let active_at_shutdown = server.sessions.len();
    server.sessions.clear();
    server.log_json(
        "relay_shutting_down",
        serde_json::json!({
            "cleared_sessions": active_at_shutdown,
            "max_rss_kb": rss_kb,
            "cpu_time_ms": cpu_ms,
        }),
    );
}

#[cfg(test)]
mod forwarding_integration_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{FrameHeader, FLAG_ENCRYPTED, MAGIC, VERSION};

    #[test]
    fn test_tun_is_absent_from_default_config_and_old_json() {
        let default_json = serde_json::to_string(&RelayConfig::default()).unwrap();
        assert!(!default_json.contains("\"tun\""));
        assert!(!default_json.contains("\"ip_forwarding_authorization\""));
        let old_config: RelayConfig =
            serde_json::from_str(r#"{"bind_address":"127.0.0.1:5895"}"#).unwrap();
        assert!(old_config.tun.is_none());
    }

    #[test]
    fn test_replay_window_bounds() {
        let mut rw = ReplayWindow::new(128);
        assert!(!rw.check_and_mark(0));
        assert!(rw.check_and_mark(1));
        assert!(rw.check_and_mark(10));
        assert!(rw.check_and_mark(5));
        assert!(!rw.check_and_mark(5));
        assert!(rw.check_and_mark(300));
        assert!(!rw.check_and_mark(10));
    }

    #[test]
    fn handshake_nonce_cache_capacity_never_reopens_replay_window() {
        let cfg = RelayConfig::default();
        let signing = SigningKey::from_bytes(&[0x55u8; 32]);
        let mut srv = RelayServer::new(cfg, signing, Some(vec![0x99; 32])).unwrap();
        let now = Instant::now();
        let nonce = [0x42; 16];
        srv.seen_handshakes.insert(nonce, now);
        for value in 0..4095u16 {
            srv.seen_handshakes
                .insert(value.to_be_bytes().repeat(8).try_into().unwrap(), now);
        }
        assert_eq!(srv.seen_handshakes.len(), 4096);
        let init = HandshakeInit {
            session_id: 7,
            timestamp_ms: unix_now_ms(),
            client_nonce: nonce,
            client_ephemeral_pub: [0; 32],
            client_identity_pub: [0; 32],
            client_signature: [0; 64],
            psk_mac_tag: [0; 32],
        };
        assert_eq!(
            srv.validate_handshake_init(&init, now),
            HandshakeStatusCode::ReplayedNonce
        );
        assert_eq!(srv.seen_handshakes.len(), 4096);

        let fresh = HandshakeInit {
            client_nonce: [0x43; 16],
            ..init
        };
        assert_eq!(
            srv.validate_handshake_init(&fresh, now),
            HandshakeStatusCode::CapacityExceeded
        );
        assert_eq!(srv.seen_handshakes.len(), 4096);
    }

    #[test]
    fn test_relay_reassembly_and_cipher_roundtrip() {
        let key = [0x42u8; 32];
        let salt = [0x11u8; 4];
        let ctx = CipherContext { key, salt };
        let hdr = FrameHeader {
            magic: MAGIC,
            version: VERSION,
            frame_type: FrameType::Data,
            flags: FLAG_ENCRYPTED,
            path_id: 2,
            fragment_index: 0,
            fragment_count: 1,
            session_id: 0xABCD,
            packet_sequence: 7,
            stream_sequence: 1,
            message_id: 3,
            payload_length: 0,
            reserved: 0,
        };
        let wire = ctx.seal_frame(&hdr, b"hello linux relay").unwrap();
        let (dec_hdr, pt) = ctx.open_frame(&wire).unwrap();
        assert_eq!(dec_hdr.path_id, 2);
        assert_eq!(pt, b"hello linux relay");

        let mut buf = ReassemblyBuffer::new(32, 65536, 100);
        let emitted = buf.insert(dec_hdr, pt, Instant::now());
        assert_eq!(emitted, vec![b"hello linux relay".to_vec()]);
    }

    #[test]
    fn test_protected_secret_file_permissions() {
        let dir = env::temp_dir().join(format!("mf-rust-perm-test-{}", unix_now_ms()));
        fs::create_dir_all(&dir).unwrap();
        let good_path = dir.join("good.key");
        write_protected_file(&good_path, "0011223344556677").unwrap();
        assert_eq!(
            read_protected_hex_file(&good_path).unwrap(),
            vec![0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]
        );

        let weak_path = dir.join("weak.key");
        fs::write(&weak_path, "00112233").unwrap();
        fs::set_permissions(&weak_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_protected_hex_file(&weak_path).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_relay_rate_limit_and_psk_rejection() {
        let mut cfg = RelayConfig::default();
        cfg.require_psk = true;
        cfg.max_handshakes_per_ip_per_minute = 2;
        let signing = SigningKey::from_bytes(&[0x55u8; 32]);
        let mut srv = RelayServer::new(cfg, signing, Some(vec![0x99u8; 32])).unwrap();
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();

        let bad_init = vec![0u8; 192];
        let hdr = FrameHeader {
            magic: MAGIC,
            version: VERSION,
            frame_type: FrameType::HandshakeInit,
            flags: 0,
            path_id: 1,
            fragment_index: 0,
            fragment_count: 1,
            session_id: 42,
            packet_sequence: 1,
            stream_sequence: 0,
            message_id: 0,
            payload_length: 192,
            reserved: 0,
        };
        let wire = encode_unencrypted_handshake(&hdr, &bad_init).unwrap();

        // First two malformed/unauthenticated attempts return signed rejection Ack (status 4 InvalidPsk)
        assert!(srv.handle_datagram(&wire, peer).is_some());
        assert!(srv.handle_datagram(&wire, peer).is_some());
        // Third attempt within 60s hits per-IP rate limit and is dropped silently
        assert!(srv.handle_datagram(&wire, peer).is_none());
        assert_eq!(srv.total_rejected_handshakes, 3);
    }
}
