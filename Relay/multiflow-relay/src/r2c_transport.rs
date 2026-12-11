#![allow(dead_code)] // No live TUN/UDP adapter calls this opt-in transport yet.

//! Session-scoped, bounded R2C DATA and ACK state. The caller must prove session
//! authorization and supply an explicitly granted, recently authenticated path.

use crate::protocol::{
    CipherContext, FrameHeader, FrameType, ACK_PAYLOAD_SIZE, FLAG_ENCRYPTED, MAGIC, VERSION,
};
use crate::tun::validate_ip_packet;
use std::collections::{BTreeSet, VecDeque};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

pub(crate) const INNER_PACKET_LIMIT: usize = 1280;
pub(crate) const MAX_PENDING_FRAMES: usize = 256;
pub(crate) const MAX_PENDING_BYTES: usize = 512 * 1024;
pub(crate) const RETRY_AFTER: Duration = Duration::from_millis(200);
pub(crate) const MAX_RETRIES: u8 = 2;
pub(crate) const PATH_MAX_AGE: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum R2cError {
    Unauthorized,
    InvalidGrant,
    AddressInUse,
    NoAddressGrant,
    WrongDestination,
    InvalidPacket(&'static str),
    NoEligiblePath,
    QueueFull,
    SequenceExhausted,
    EncryptionFailed(&'static str),
}

#[derive(Clone)]
pub(crate) struct AddressGrant {
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub allowed_paths: BTreeSet<u8>,
}

impl AddressGrant {
    pub fn new(
        ipv4: Option<Ipv4Addr>,
        ipv6: Option<Ipv6Addr>,
        allowed_paths: BTreeSet<u8>,
    ) -> Result<Self, R2cError> {
        if (ipv4.is_none() && ipv6.is_none())
            || allowed_paths.is_empty()
            || ipv4.is_some_and(|ip| {
                ip.is_unspecified()
                    || ip.is_multicast()
                    || ip.is_broadcast()
                    || ip.is_loopback()
                    || ip.is_link_local()
            })
            || ipv6.is_some_and(|ip| {
                ip.is_unspecified()
                    || ip.is_multicast()
                    || ip.is_loopback()
                    || ip.is_unicast_link_local()
            })
        {
            return Err(R2cError::InvalidGrant);
        }
        Ok(Self {
            ipv4,
            ipv6,
            allowed_paths,
        })
    }

    pub fn owns_destination(&self, packet: &[u8]) -> bool {
        match packet.first().map(|byte| byte >> 4) {
            Some(4) if packet.len() >= 20 => {
                self.ipv4.is_some_and(|ip| packet[16..20] == ip.octets())
            }
            Some(6) if packet.len() >= 40 => {
                self.ipv6.is_some_and(|ip| packet[24..40] == ip.octets())
            }
            _ => false,
        }
    }

    pub fn owns_source(&self, packet: &[u8]) -> bool {
        match packet.first().map(|byte| byte >> 4) {
            Some(4) if packet.len() >= 20 => {
                self.ipv4.is_some_and(|ip| packet[12..16] == ip.octets())
            }
            Some(6) if packet.len() >= 40 => {
                self.ipv6.is_some_and(|ip| packet[8..24] == ip.octets())
            }
            _ => false,
        }
    }
}

pub(crate) struct OutboundFrame {
    pub peer: SocketAddr,
    pub wire: Vec<u8>,
}

struct Attempt {
    packet_sequence: u64,
    path_id: u8,
}

struct PendingFrame {
    stream_sequence: u64,
    message_id: u32,
    packet: Vec<u8>,
    attempts: Vec<Attempt>,
    retries: u8,
    due_at: Instant,
}

#[derive(Default)]
pub(crate) struct R2cTransport {
    pub grant: Option<AddressGrant>,
    next_stream_sequence: u64,
    next_message_id: u32,
    pending: VecDeque<PendingFrame>,
    pending_bytes: usize,
}

impl R2cTransport {
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }
    pub fn pending_bytes(&self) -> usize {
        self.pending_bytes
    }
    pub fn clear(&mut self) {
        self.grant = None;
        self.drop_pending();
    }
    pub fn drop_pending(&mut self) {
        self.pending.clear();
        self.pending_bytes = 0;
    }

    /// Discard a prepared logical frame when the UDP send fails. Sequence values
    /// remain consumed so a retry can never reuse an AEAD nonce.
    pub fn abort_prepared(&mut self, packet_sequence: u64) {
        if let Some(index) = self.pending.iter().position(|pending| {
            pending
                .attempts
                .iter()
                .any(|attempt| attempt.packet_sequence == packet_sequence)
        }) {
            let removed = self.pending.remove(index).unwrap();
            self.pending_bytes -= removed.packet.len();
        }
    }

    pub fn encode_packet(
        &mut self,
        cipher: &CipherContext,
        session_id: u64,
        packet: &[u8],
        path_id: u8,
        peer: SocketAddr,
        outgoing_sequence: &mut u64,
        now: Instant,
    ) -> Result<OutboundFrame, R2cError> {
        validate_ip_packet(packet, INNER_PACKET_LIMIT).map_err(R2cError::InvalidPacket)?;
        let grant = self.grant.as_ref().ok_or(R2cError::NoAddressGrant)?;
        if !grant.owns_destination(packet) {
            return Err(R2cError::WrongDestination);
        }
        if !grant.allowed_paths.contains(&path_id) {
            return Err(R2cError::NoEligiblePath);
        }
        if self.pending.len() >= MAX_PENDING_FRAMES
            || self.pending_bytes + packet.len() > MAX_PENDING_BYTES
        {
            return Err(R2cError::QueueFull);
        }
        let packet_sequence = outgoing_sequence
            .checked_add(1)
            .ok_or(R2cError::SequenceExhausted)?;
        let stream_sequence = self
            .next_stream_sequence
            .checked_add(1)
            .ok_or(R2cError::SequenceExhausted)?;
        let message_id = self
            .next_message_id
            .checked_add(1)
            .ok_or(R2cError::SequenceExhausted)?;
        let header = data_header(
            session_id,
            packet_sequence,
            stream_sequence,
            message_id,
            path_id,
        );
        let wire = cipher
            .seal_frame(&header, packet)
            .map_err(R2cError::EncryptionFailed)?;
        *outgoing_sequence = packet_sequence;
        self.next_stream_sequence = stream_sequence;
        self.next_message_id = message_id;
        self.pending_bytes += packet.len();
        self.pending.push_back(PendingFrame {
            stream_sequence,
            message_id,
            packet: packet.to_vec(),
            attempts: vec![Attempt {
                packet_sequence,
                path_id,
            }],
            retries: 0,
            due_at: now + RETRY_AFTER,
        });
        Ok(OutboundFrame { peer, wire })
    }

    /// ACK payload is authenticated by the caller before this method runs.
    /// Only an exact attempted packet/stream/path tuple retires one logical DATA frame.
    pub fn accept_ack(&mut self, header: &FrameHeader, payload: &[u8]) -> bool {
        if header.frame_type != FrameType::Ack
            || header.fragment_index != 0
            || header.fragment_count != 1
            || header.message_id != 0
            || payload.len() != ACK_PAYLOAD_SIZE
            || payload[25..28] != [0; 3]
        {
            return false;
        }
        let packet_sequence = u64::from_be_bytes(payload[0..8].try_into().unwrap());
        let stream_sequence = u64::from_be_bytes(payload[8..16].try_into().unwrap());
        let path_id = payload[24];
        if packet_sequence == 0 || header.stream_sequence != packet_sequence {
            return false;
        }
        let Some(index) = self.pending.iter().position(|pending| {
            pending.stream_sequence == stream_sequence
                && pending.attempts.iter().any(|attempt| {
                    attempt.packet_sequence == packet_sequence && attempt.path_id == path_id
                })
        }) else {
            return false;
        };
        let retired = self.pending.remove(index).unwrap();
        self.pending_bytes -= retired.packet.len();
        true
    }

    /// A caller drives retries with a deterministic clock. An exhausted frame
    /// expires on its next deadline; no ACK or path can make it deliver twice.
    pub fn retry_due(
        &mut self,
        cipher: &CipherContext,
        session_id: u64,
        path_id: u8,
        peer: SocketAddr,
        outgoing_sequence: &mut u64,
        now: Instant,
    ) -> Result<Vec<OutboundFrame>, R2cError> {
        if !self
            .grant
            .as_ref()
            .is_some_and(|grant| grant.allowed_paths.contains(&path_id))
        {
            return Err(R2cError::NoEligiblePath);
        }
        let mut outbound = Vec::new();
        let mut index = 0;
        while index < self.pending.len() {
            if now < self.pending[index].due_at {
                index += 1;
                continue;
            }
            if self.pending[index].retries >= MAX_RETRIES {
                let expired = self.pending.remove(index).unwrap();
                self.pending_bytes -= expired.packet.len();
                continue;
            }
            let packet_sequence = outgoing_sequence
                .checked_add(1)
                .ok_or(R2cError::SequenceExhausted)?;
            let pending = &mut self.pending[index];
            let header = data_header(
                session_id,
                packet_sequence,
                pending.stream_sequence,
                pending.message_id,
                path_id,
            );
            let wire = cipher
                .seal_frame(&header, &pending.packet)
                .map_err(R2cError::EncryptionFailed)?;
            *outgoing_sequence = packet_sequence;
            pending.attempts.push(Attempt {
                packet_sequence,
                path_id,
            });
            pending.retries += 1;
            pending.due_at = now + RETRY_AFTER;
            outbound.push(OutboundFrame { peer, wire });
            index += 1;
        }
        Ok(outbound)
    }
}

fn data_header(
    session_id: u64,
    packet_sequence: u64,
    stream_sequence: u64,
    message_id: u32,
    path_id: u8,
) -> FrameHeader {
    FrameHeader {
        magic: MAGIC,
        version: VERSION,
        frame_type: FrameType::Data,
        flags: FLAG_ENCRYPTED,
        path_id,
        fragment_index: 0,
        fragment_count: 1,
        session_id,
        packet_sequence,
        stream_sequence,
        message_id,
        payload_length: 0,
        reserved: 0,
    }
}

#[cfg(test)]
mod address_tests {
    use super::*;

    #[test]
    fn destination_ownership_rejects_truncated_packets_without_panicking() {
        let grant = AddressGrant::new(
            Some(Ipv4Addr::new(10, 77, 0, 2)),
            Some("fd77::2".parse().unwrap()),
            BTreeSet::from([1]),
        )
        .unwrap();
        assert!(!grant.owns_destination(&[]));
        assert!(!grant.owns_destination(&[0x45]));
        assert!(!grant.owns_destination(&[0x60]));
        assert!(!grant.owns_destination(&[0x60; 39]));
    }

    #[test]
    fn address_grants_reject_host_local_addresses() {
        for address in [Ipv4Addr::LOCALHOST, Ipv4Addr::new(169, 254, 1, 2)] {
            assert!(AddressGrant::new(Some(address), None, BTreeSet::from([1])).is_err());
        }
        for address in [Ipv6Addr::LOCALHOST, "fe80::1".parse().unwrap()] {
            assert!(AddressGrant::new(None, Some(address), BTreeSet::from([1])).is_err());
        }
    }
}
