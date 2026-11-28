use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};

type HmacSha256 = Hmac<Sha256>;

pub const MAGIC: u16 = 0x4D46;
pub const VERSION: u8 = 0x02;
pub const HEADER_WIRE_SIZE: usize = 40;
pub const AEAD_TAG_SIZE: usize = 16;
pub const MAX_TARGET_DATAGRAM_BYTES: usize = 1380;
pub const MAX_ALLOWED_PAYLOAD_BYTES: usize = MAX_TARGET_DATAGRAM_BYTES - HEADER_WIRE_SIZE - AEAD_TAG_SIZE;

pub const HANDSHAKE_INIT_SIZE: usize = 192;
pub const HANDSHAKE_INIT_PREFIX_SIZE: usize = 96;
pub const HANDSHAKE_ACK_SIZE: usize = 186;
pub const ACK_PAYLOAD_SIZE: usize = 36;
pub const HEARTBEAT_PAYLOAD_SIZE: usize = 16;
pub const CONTROL_PAYLOAD_SIZE: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    Data = 0x01,
    Heartbeat = 0x02,
    Ack = 0x03,
    Control = 0x04,
    HandshakeInit = 0x05,
    HandshakeAck = 0x06,
}

impl FrameType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::Data),
            0x02 => Some(Self::Heartbeat),
            0x03 => Some(Self::Ack),
            0x04 => Some(Self::Control),
            0x05 => Some(Self::HandshakeInit),
            0x06 => Some(Self::HandshakeAck),
            _ => None,
        }
    }
}

pub const FLAG_ENCRYPTED: u8 = 0x01;
#[allow(dead_code)]
pub const FLAG_DUPLICATE: u8 = 0x02;
#[allow(dead_code)]
pub const FLAG_END_OF_MESSAGE: u8 = 0x04;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HandshakeStatusCode {
    Ok = 0,
    ExpiredTimestamp = 1,
    ReplayedNonce = 2,
    UnauthorizedClient = 3,
    InvalidPsk = 4,
    CapacityExceeded = 5,
    #[allow(dead_code)]
    InvalidKey = 6,
    #[allow(dead_code)]
    Other = 7,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub magic: u16,
    pub version: u8,
    pub frame_type: FrameType,
    pub flags: u8,
    pub path_id: u8,
    pub fragment_index: u8,
    pub fragment_count: u8,
    pub session_id: u64,
    pub packet_sequence: u64,
    pub stream_sequence: u64,
    pub message_id: u32,
    pub payload_length: u16,
    pub reserved: u16,
}

impl FrameHeader {
    pub fn serialize(&self) -> [u8; HEADER_WIRE_SIZE] {
        let mut out = [0u8; HEADER_WIRE_SIZE];
        out[0..2].copy_from_slice(&self.magic.to_be_bytes());
        out[2] = self.version;
        out[3] = self.frame_type as u8;
        out[4] = self.flags;
        out[5] = self.path_id;
        out[6] = self.fragment_index;
        out[7] = self.fragment_count;
        out[8..16].copy_from_slice(&self.session_id.to_be_bytes());
        out[16..24].copy_from_slice(&self.packet_sequence.to_be_bytes());
        out[24..32].copy_from_slice(&self.stream_sequence.to_be_bytes());
        out[32..36].copy_from_slice(&self.message_id.to_be_bytes());
        out[36..38].copy_from_slice(&self.payload_length.to_be_bytes());
        out[38..40].copy_from_slice(&self.reserved.to_be_bytes());
        out
    }

    pub fn parse(raw: &[u8]) -> Result<Self, &'static str> {
        if raw.len() > MAX_TARGET_DATAGRAM_BYTES {
            return Err("datagram exceeds MTU bound");
        }
        if raw.len() < HEADER_WIRE_SIZE {
            return Err("datagram shorter than fixed header");
        }
        let magic = u16::from_be_bytes([raw[0], raw[1]]);
        if magic != MAGIC {
            return Err("invalid magic");
        }
        if raw[2] != VERSION {
            return Err("unsupported protocol version");
        }
        let frame_type = FrameType::from_u8(raw[3]).ok_or("invalid frame type")?;
        let flags = raw[4];
        let path_id = raw[5];
        let fragment_index = raw[6];
        let fragment_count = raw[7];
        if fragment_count < 1 || fragment_index >= fragment_count {
            return Err("invalid fragment bounds");
        }
        let session_id = u64::from_be_bytes(raw[8..16].try_into().unwrap());
        let packet_sequence = u64::from_be_bytes(raw[16..24].try_into().unwrap());
        let stream_sequence = u64::from_be_bytes(raw[24..32].try_into().unwrap());
        let message_id = u32::from_be_bytes(raw[32..36].try_into().unwrap());
        let payload_length = u16::from_be_bytes([raw[36], raw[37]]);
        let reserved = u16::from_be_bytes([raw[38], raw[39]]);

        if reserved != 0 {
            return Err("non-zero reserved bytes rejected");
        }
        if payload_length as usize > MAX_ALLOWED_PAYLOAD_BYTES {
            return Err("payload exceeds MTU limit");
        }

        Ok(Self {
            magic,
            version: raw[2],
            frame_type,
            flags,
            path_id,
            fragment_index,
            fragment_count,
            session_id,
            packet_sequence,
            stream_sequence,
            message_id,
            payload_length,
            reserved,
        })
    }
}

#[derive(Clone)]
pub struct CipherContext {
    pub key: [u8; 32],
    pub salt: [u8; 4],
}

impl CipherContext {
    fn make_nonce(&self, packet_sequence: u64) -> Result<[u8; 12], &'static str> {
        if packet_sequence == 0 {
            return Err("zero packet sequence nonce forbidden");
        }
        let mut nonce = [0u8; 12];
        nonce[0..4].copy_from_slice(&self.salt);
        nonce[4..12].copy_from_slice(&packet_sequence.to_be_bytes());
        Ok(nonce)
    }

    pub fn open_frame(&self, wire: &[u8]) -> Result<(FrameHeader, Vec<u8>), &'static str> {
        let header = FrameHeader::parse(wire)?;
        if (header.flags & FLAG_ENCRYPTED) == 0 {
            return Err("unencrypted non-handshake frame rejected");
        }
        let payload_len = header.payload_length as usize;
        let expected_total = HEADER_WIRE_SIZE + payload_len + AEAD_TAG_SIZE;
        if wire.len() != expected_total {
            return Err("wire frame length mismatch");
        }
        let aad = &wire[0..HEADER_WIRE_SIZE];
        let ct_and_tag = &wire[HEADER_WIRE_SIZE..expected_total];
        let nonce_bytes = self.make_nonce(header.packet_sequence)?;
        let cipher = ChaCha20Poly1305::new((&self.key).into());
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: ct_and_tag,
                    aad,
                },
            )
            .map_err(|_| "AEAD tag verification failed")?;
        Ok((header, plaintext))
    }

    pub fn seal_frame(&self, header: &FrameHeader, plaintext: &[u8]) -> Result<Vec<u8>, &'static str> {
        if plaintext.len() > MAX_ALLOWED_PAYLOAD_BYTES {
            return Err("payload exceeds MTU limit");
        }
        let mut h = *header;
        h.flags |= FLAG_ENCRYPTED;
        h.payload_length = plaintext.len() as u16;
        let aad = h.serialize();
        let nonce_bytes = self.make_nonce(h.packet_sequence)?;
        let cipher = ChaCha20Poly1305::new((&self.key).into());
        let ct_and_tag = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), Payload { msg: plaintext, aad: &aad })
            .map_err(|_| "AEAD seal error")?;
        let mut out = Vec::with_capacity(HEADER_WIRE_SIZE + ct_and_tag.len());
        out.extend_from_slice(&aad);
        out.extend_from_slice(&ct_and_tag);
        Ok(out)
    }
}

pub fn encode_unencrypted_handshake(header: &FrameHeader, payload: &[u8]) -> Result<Vec<u8>, &'static str> {
    if payload.len() > MAX_ALLOWED_PAYLOAD_BYTES {
        return Err("handshake payload exceeds MTU limit");
    }
    let mut h = *header;
    h.flags &= !FLAG_ENCRYPTED;
    h.payload_length = payload.len() as u16;
    let aad = h.serialize();
    let mut out = Vec::with_capacity(HEADER_WIRE_SIZE + payload.len());
    out.extend_from_slice(&aad);
    out.extend_from_slice(payload);
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct HandshakeInit {
    pub session_id: u64,
    pub timestamp_ms: i64,
    pub client_nonce: [u8; 16],
    pub client_ephemeral_pub: [u8; 32],
    pub client_identity_pub: [u8; 32],
    pub client_signature: [u8; 64],
    pub psk_mac_tag: [u8; 32],
}

impl HandshakeInit {
    pub fn parse(raw: &[u8]) -> Result<Self, &'static str> {
        if raw.len() != HANDSHAKE_INIT_SIZE {
            return Err("malformed handshakeInit payload length");
        }
        Ok(Self {
            session_id: u64::from_be_bytes(raw[0..8].try_into().unwrap()),
            timestamp_ms: i64::from_be_bytes(raw[8..16].try_into().unwrap()),
            client_nonce: raw[16..32].try_into().unwrap(),
            client_ephemeral_pub: raw[32..64].try_into().unwrap(),
            client_identity_pub: raw[64..96].try_into().unwrap(),
            client_signature: raw[96..160].try_into().unwrap(),
            psk_mac_tag: raw[160..192].try_into().unwrap(),
        })
    }

    pub fn transcript_prefix(&self) -> [u8; HANDSHAKE_INIT_PREFIX_SIZE] {
        let mut out = [0u8; HANDSHAKE_INIT_PREFIX_SIZE];
        out[0..8].copy_from_slice(&self.session_id.to_be_bytes());
        out[8..16].copy_from_slice(&self.timestamp_ms.to_be_bytes());
        out[16..32].copy_from_slice(&self.client_nonce);
        out[32..64].copy_from_slice(&self.client_ephemeral_pub);
        out[64..96].copy_from_slice(&self.client_identity_pub);
        out
    }
}

pub fn encode_ack_payload(
    ack_pkt_seq: u64,
    ack_stream_seq: u64,
    highest_contiguous_stream_seq: u64,
    path_id: u8,
    echoed_timestamp_nanos: u64,
) -> [u8; ACK_PAYLOAD_SIZE] {
    let mut out = [0u8; ACK_PAYLOAD_SIZE];
    out[0..8].copy_from_slice(&ack_pkt_seq.to_be_bytes());
    out[8..16].copy_from_slice(&ack_stream_seq.to_be_bytes());
    out[16..24].copy_from_slice(&highest_contiguous_stream_seq.to_be_bytes());
    out[24] = path_id;
    out[28..36].copy_from_slice(&echoed_timestamp_nanos.to_be_bytes());
    out
}

pub fn build_signed_handshake_ack(
    init: &HandshakeInit,
    relay_signing_key: &SigningKey,
    accepted: bool,
    status_code: HandshakeStatusCode,
    psk: Option<&[u8]>,
) -> Result<(Vec<u8>, Option<(CipherContext, CipherContext)>), &'static str> {
    let relay_identity_pub: [u8; 32] = relay_signing_key.verifying_key().to_bytes();
    let mut relay_nonce = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut relay_nonce);

    let (relay_eph_pub, ciphers, confirm_tag) = if accepted {
        let client_eph = X25519PublicKey::from(init.client_ephemeral_pub);
        let relay_eph_secret = EphemeralSecret::random_from_rng(rand::thread_rng());
        let relay_eph_pub_bytes = X25519PublicKey::from(&relay_eph_secret).to_bytes();
        let shared = relay_eph_secret.diffie_hellman(&client_eph);

        let mut transcript_hasher = Sha256::new();
        transcript_hasher.update(b"Multiflow-Transcript-v2");
        transcript_hasher.update(&init.transcript_prefix());
        transcript_hasher.update(&relay_nonce);
        transcript_hasher.update(&relay_eph_pub_bytes);
        transcript_hasher.update(&relay_identity_pub);
        if let Some(psk_bytes) = psk {
            if !psk_bytes.is_empty() {
                transcript_hasher.update(psk_bytes);
            }
        }
        let session_salt: [u8; 32] = transcript_hasher.finalize().into();

        let hkdf = Hkdf::<Sha256>::new(Some(&session_salt), shared.as_bytes());
        let mut c2r_key = [0u8; 32];
        let mut r2c_key = [0u8; 32];
        let mut c2r_salt = [0u8; 4];
        let mut r2c_salt = [0u8; 4];
        let mut confirm_key = [0u8; 32];

        hkdf.expand(b"Multiflow-v2-C2R-Key", &mut c2r_key).map_err(|_| "hkdf error")?;
        hkdf.expand(b"Multiflow-v2-R2C-Key", &mut r2c_key).map_err(|_| "hkdf error")?;
        hkdf.expand(b"Multiflow-v2-C2R-Salt", &mut c2r_salt).map_err(|_| "hkdf error")?;
        hkdf.expand(b"Multiflow-v2-R2C-Salt", &mut r2c_salt).map_err(|_| "hkdf error")?;
        hkdf.expand(b"Multiflow-v2-Confirm-Key", &mut confirm_key).map_err(|_| "hkdf error")?;

        let mut ack_unsigned = [0u8; 90];
        ack_unsigned[0..8].copy_from_slice(&init.session_id.to_be_bytes());
        ack_unsigned[8] = 1;
        ack_unsigned[9] = status_code as u8;
        ack_unsigned[10..26].copy_from_slice(&relay_nonce);
        ack_unsigned[26..58].copy_from_slice(&relay_eph_pub_bytes);
        ack_unsigned[58..90].copy_from_slice(&relay_identity_pub);

        let mut mac = <HmacSha256 as Mac>::new_from_slice(&confirm_key).map_err(|_| "hmac error")?;
        mac.update(b"Multiflow-Confirm-v2");
        mac.update(&init.transcript_prefix());
        mac.update(&ack_unsigned);
        let confirm_tag: [u8; 32] = mac.finalize().into_bytes().into();

        (
            relay_eph_pub_bytes,
            Some((
                CipherContext { key: c2r_key, salt: c2r_salt },
                CipherContext { key: r2c_key, salt: r2c_salt },
            )),
            confirm_tag,
        )
    } else {
        ([0u8; 32], None, [0u8; 32])
    };

    let mut ack = vec![0u8; HANDSHAKE_ACK_SIZE];
    ack[0..8].copy_from_slice(&init.session_id.to_be_bytes());
    ack[8] = if accepted { 1 } else { 0 };
    ack[9] = status_code as u8;
    ack[10..26].copy_from_slice(&relay_nonce);
    ack[26..58].copy_from_slice(&relay_eph_pub);
    ack[58..90].copy_from_slice(&relay_identity_pub);
    ack[90..122].copy_from_slice(&confirm_tag);

    let mut sig_msg = Vec::with_capacity(24 + HANDSHAKE_INIT_PREFIX_SIZE + 122);
    sig_msg.extend_from_slice(b"Multiflow-Relay-Auth-v2");
    sig_msg.extend_from_slice(&init.transcript_prefix());
    sig_msg.extend_from_slice(&ack[0..122]);
    let signature: Signature = relay_signing_key.sign(&sig_msg);
    ack[122..186].copy_from_slice(&signature.to_bytes());

    Ok((ack, ciphers))
}

pub fn verify_psk_mac(init: &HandshakeInit, psk: &[u8]) -> bool {
    let key_digest = Sha256::digest(psk);
    let Ok(mut mac) = <HmacSha256 as Mac>::new_from_slice(&key_digest) else {
        return false;
    };
    mac.update(b"Multiflow-PSK-v2");
    mac.update(&init.transcript_prefix());
    let expected = mac.finalize().into_bytes();
    bool::from(expected.as_slice().ct_eq(&init.psk_mac_tag))
}

pub fn verify_client_signature(init: &HandshakeInit) -> bool {
    if init.client_identity_pub == [0u8; 32] {
        return false;
    }
    let Ok(pub_key) = VerifyingKey::from_bytes(&init.client_identity_pub) else {
        return false;
    };
    let sig = Signature::from_bytes(&init.client_signature);
    let mut msg = Vec::with_capacity(24 + HANDSHAKE_INIT_PREFIX_SIZE);
    msg.extend_from_slice(b"Multiflow-Client-Auth-v2");
    msg.extend_from_slice(&init.transcript_prefix());
    pub_key.verify(&msg, &sig).is_ok()
}

pub fn fingerprint_hex(pub_bytes: &[u8; 32]) -> String {
    let digest = Sha256::digest(pub_bytes);
    digest[0..8].iter().map(|b| format!("{b:02x}")).collect()
}
