//! MFD1 is a pull-only extension inside authenticated v2 CONTROL and ACK frames.
//! One negotiated budget covers every path for the lifetime of a session.
use rand::RngCore;
use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

const MAX_BYTES: u32 = 512 * 1024 * 1024;
const CHUNK: u32 = 1200;
const MAGIC: &[u8] = b"MFD1";

#[derive(Default)]
pub struct Download {
    grant: Option<(u32, u16, Instant)>,
    // Only two paths. A peer change requires a fresh encrypted return-route challenge.
    peers: [Option<(SocketAddr, [u8; 16])>; 2],
}

impl Download {
    pub fn respond(
        &mut self,
        authorized: bool,
        peer: SocketAddr,
        path: u8,
        request: &[u8],
        now: Instant,
    ) -> Option<Vec<u8>> {
        if !authorized || request.len() != 64 || !request.starts_with(MAGIC) {
            return None;
        }
        let slot = self.peers.get_mut(usize::from(path.checked_sub(1)?))?;
        let n = u32::from_be_bytes(request[5..9].try_into().ok()?);
        let seconds = u16::from_be_bytes(request[9..11].try_into().ok()?);
        if n == 0 {
            return None;
        }
        match request[4] {
            1 if seconds != 0 => {
                let grant = self.grant.get_or_insert_with(|| {
                    let duration = seconds.min(300);
                    (
                        n.min(MAX_BYTES),
                        duration,
                        now + Duration::from_secs(duration.into()),
                    )
                });
                if now >= grant.2 || grant.0 == 0 {
                    return None;
                }
                let token: [u8; 16] = rand::random();
                *slot = Some((peer, token));
                // 36-byte ACK + 27 bytes <= the 64-byte request before address proof.
                let mut out = b"MFD1\x01".to_vec();
                out.extend_from_slice(&grant.0.to_be_bytes());
                out.extend_from_slice(&grant.1.to_be_bytes());
                out.extend_from_slice(&token);
                Some(out)
            }
            2 if n <= CHUNK => {
                let (source, token) = slot.as_ref()?;
                let (left, _, until) = self.grant.as_mut()?;
                if *source != peer || request[11..27] != *token || now >= *until || *left < n {
                    return None;
                }
                *left -= n;
                let mut data = b"MFD1\x02".to_vec();
                data.resize(5 + n as usize, 0);
                rand::thread_rng().fill_bytes(&mut data[5..]);
                Some(data)
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request(op: u8, bytes: u32) -> [u8; 64] {
        let mut req = [0; 64];
        req[..4].copy_from_slice(MAGIC);
        req[4] = op;
        req[5..9].copy_from_slice(&bytes.to_be_bytes());
        req[10] = 1;
        req
    }

    #[test]
    fn authorization_and_return_path() {
        let mut state = Download::default();
        let peer = "127.0.0.1:4598".parse().unwrap();
        let now = Instant::now();
        let hello = request(1, u32::MAX);
        assert!(state.respond(false, peer, 1, &hello, now).is_none());
        assert!(state.respond(true, peer, 3, &hello, now).is_none());
        assert!(state.respond(true, peer, 1, &hello[..12], now).is_none());
        let grant = state.respond(true, peer, 1, &hello, now).unwrap();
        assert!(grant.len() + 36 <= hello.len());
        assert_eq!(&grant[5..9], &MAX_BYTES.to_be_bytes());
        let mut pull = request(2, 1200);
        assert!(state.respond(true, peer, 1, &pull, now).is_none());
        pull[11..27].copy_from_slice(&grant[11..27]);
        assert!(state
            .respond(true, "127.0.0.1:4599".parse().unwrap(), 1, &pull, now)
            .is_none());
        assert!(state.respond(true, peer, 2, &pull, now).is_none());
        assert_eq!(
            state.respond(true, peer, 1, &pull, now).unwrap().len(),
            1205
        );
        pull[5..9].copy_from_slice(&1201u32.to_be_bytes());
        assert!(state.respond(true, peer, 1, &pull, now).is_none());
    }

    #[test]
    fn shared_limit_and_expiry() {
        for expire in [true, false] {
            let mut state = Download::default();
            let peer = "127.0.0.1:4598".parse().unwrap();
            let start = Instant::now();
            for path in [1, 2] {
                let grant = state
                    .respond(true, peer, path, &request(1, 1300), start)
                    .unwrap();
                let mut pull = request(2, 1200);
                pull[11..27].copy_from_slice(&grant[11..27]);
                let now = if expire {
                    start + Duration::from_secs(1)
                } else {
                    start
                };
                assert_eq!(
                    state.respond(true, peer, path, &pull, now).is_some(),
                    !expire && path == 1
                );
            }
            assert!(state
                .respond(
                    true,
                    peer,
                    1,
                    &request(1, 1300),
                    start + Duration::from_secs(2)
                )
                .is_none());
        }
    }
}
