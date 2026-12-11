#![allow(dead_code)] // The production TUN data plane remains disabled.

//! Cancellable, bounded TUN I/O. Only the worker owns the file descriptor;
//! the UDP/forwarder thread uses `ChannelTun` without blocking on device I/O.
//! The supplied device MUST use nonblocking reads and writes.

use crate::packet_forwarder::PacketTun;
use crate::tun::{validate_ip_packet, TunDevice};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
    Arc, Mutex,
};
use std::thread::{self, JoinHandle};
use std::time::Duration;

pub(crate) const INNER_MTU: usize = 1280;
pub(crate) const MAX_CHANNEL_PACKETS: usize = 256;

struct WriteCommand {
    session_id: u64,
    epoch: u64,
    packet: Vec<u8>,
}

#[derive(Default)]
struct Permits {
    next_epoch: u64,
    read_epoch: u64,
    active: HashMap<u64, u64>,
}

pub(crate) struct ChannelTun {
    to_device: SyncSender<WriteCommand>,
    from_device: Receiver<(u64, Vec<u8>)>,
    cancelled: Arc<AtomicBool>,
    fault: Arc<Mutex<Option<io::ErrorKind>>>,
    authorized: Arc<Mutex<Permits>>,
}

impl ChannelTun {
    /// Call only after the relay has verified credentials and installed an address grant.
    pub fn authorize_session(&mut self, session_id: u64) -> io::Result<()> {
        let mut permits = self.authorized.lock().expect("worker authorization lock");
        permits.next_epoch = permits
            .next_epoch
            .checked_add(1)
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let epoch = permits.next_epoch;
        permits.active.insert(session_id, epoch);
        Ok(())
    }

    pub fn revoke_session(&mut self, session_id: u64) {
        self.revoke_session_with(session_id, || {});
    }

    /// Flush a mock device while the worker cannot read or write it. A real
    /// device must be stopped before reassigning an inner address.
    pub fn revoke_session_with(&mut self, session_id: u64, flush: impl FnOnce()) {
        let mut permits = self.authorized.lock().expect("worker authorization lock");
        permits.active.remove(&session_id);
        if let Some(next) = permits.read_epoch.checked_add(1) {
            permits.read_epoch = next;
        } else {
            permits.active.clear();
            self.cancelled.store(true, Ordering::Release);
        }
        flush();
    }

    fn ensure_running(&self) -> io::Result<()> {
        if let Some(kind) = *self.fault.lock().expect("worker fault lock") {
            return Err(kind.into());
        }
        if self.cancelled.load(Ordering::Acquire) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        Ok(())
    }
}

impl PacketTun for ChannelTun {
    fn read_packet(&mut self) -> io::Result<Vec<u8>> {
        self.ensure_running()?;
        loop {
            match self.from_device.try_recv() {
                Ok((epoch, packet)) => {
                    if epoch
                        == self
                            .authorized
                            .lock()
                            .expect("worker authorization lock")
                            .read_epoch
                    {
                        self.ensure_running()?;
                        return Ok(packet);
                    }
                }
                Err(TryRecvError::Empty) => return Err(io::ErrorKind::WouldBlock.into()),
                Err(TryRecvError::Disconnected) => return Err(io::ErrorKind::BrokenPipe.into()),
            }
        }
    }

    fn write_packet(&mut self, packet: &[u8]) -> io::Result<()> {
        let _ = packet;
        Err(io::ErrorKind::PermissionDenied.into())
    }

    fn write_packet_for_session(&mut self, session_id: u64, packet: &[u8]) -> io::Result<()> {
        self.ensure_running()?;
        let permits = self.authorized.lock().expect("worker authorization lock");
        let epoch = *permits
            .active
            .get(&session_id)
            .ok_or(io::ErrorKind::PermissionDenied)?;
        validate_ip_packet(packet, INNER_MTU)
            .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
        match self.to_device.try_send(WriteCommand {
            session_id,
            epoch,
            packet: packet.to_vec(),
        }) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => Err(io::ErrorKind::WouldBlock.into()),
            Err(TrySendError::Disconnected(_)) => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }

    fn revoke_session(&mut self, session_id: u64) {
        ChannelTun::revoke_session(self, session_id);
    }

    fn authorize_session(&mut self, session_id: u64) -> io::Result<()> {
        ChannelTun::authorize_session(self, session_id)
    }

    fn cancel(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        self.authorized
            .lock()
            .expect("worker authorization lock")
            .active
            .clear();
    }
}

pub(crate) struct TunWorker {
    cancelled: Arc<AtomicBool>,
    fault: Arc<Mutex<Option<io::ErrorKind>>>,
    join: Option<JoinHandle<()>>,
}

impl TunWorker {
    #[cfg(target_os = "linux")]
    pub fn open_linux(
        config: &crate::tun::TunConfig,
        queue_packets: usize,
    ) -> io::Result<(Self, ChannelTun)> {
        let device = TunDevice::open_nonblocking(config)?;
        Self::spawn(device, queue_packets)
    }

    /// Spawn only with a nonblocking device. No live `serve` path calls this.
    pub fn spawn<I: Read + Write + Send + 'static>(
        mut device: TunDevice<I>,
        queue_packets: usize,
    ) -> io::Result<(Self, ChannelTun)> {
        if device.mtu() != INNER_MTU {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "worker requires a 1280-byte TUN MTU",
            ));
        }
        if !(1..=MAX_CHANNEL_PACKETS).contains(&queue_packets) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN queue must contain 1-256 packets",
            ));
        }
        let (to_device, commands) = mpsc::sync_channel(queue_packets);
        let (packets, from_device) = mpsc::sync_channel(queue_packets);
        let cancelled = Arc::new(AtomicBool::new(false));
        let fault = Arc::new(Mutex::new(None));
        let authorized = Arc::new(Mutex::new(Permits::default()));
        let worker_cancelled = cancelled.clone();
        let worker_fault = fault.clone();
        let worker_authorized = authorized.clone();
        let join = thread::Builder::new()
            .name("multiflow-tun".into())
            .spawn(move || {
                let mut pending_read: Option<(u64, Vec<u8>)> = None;
                let mut pending_write: Option<WriteCommand> = None;
                while !worker_cancelled.load(Ordering::Acquire) {
                    if pending_write.is_none() {
                        match commands.try_recv() {
                            Ok(packet) => pending_write = Some(packet),
                            Err(TryRecvError::Disconnected) => break,
                            Err(TryRecvError::Empty) => {}
                        }
                    }
                    if let Some(command) = pending_write.take() {
                        // Revocation takes this lock, so no write can complete after it returns.
                        let allowed = worker_authorized.lock().expect("worker authorization lock");
                        if allowed.active.get(&command.session_id) != Some(&command.epoch) {
                            continue;
                        }
                        let write = device.write_packet(&command.packet);
                        drop(allowed);
                        match write {
                            Ok(()) => {}
                            Err(error) if retryable(&error) => pending_write = Some(command),
                            Err(error) => {
                                *worker_fault.lock().expect("worker fault lock") =
                                    Some(error.kind());
                                break;
                            }
                        }
                    }
                    if let Some(packet) = pending_read.take() {
                        match packets.try_send(packet) {
                            Ok(()) => {}
                            Err(TrySendError::Full(packet)) => pending_read = Some(packet),
                            Err(TrySendError::Disconnected(_)) => break,
                        }
                    }
                    if pending_read.is_none() {
                        let permits = worker_authorized.lock().expect("worker authorization lock");
                        let epoch = permits.read_epoch;
                        let read = device.read_packet();
                        drop(permits);
                        match read {
                            Ok(packet) => pending_read = Some((epoch, packet)),
                            Err(error) if retryable(&error) => {}
                            Err(error) => {
                                *worker_fault.lock().expect("worker fault lock") =
                                    Some(error.kind());
                                break;
                            }
                        }
                    }
                    thread::sleep(Duration::from_millis(1));
                }
                worker_cancelled.store(true, Ordering::Release);
            })?;
        let worker = Self {
            cancelled: cancelled.clone(),
            fault: fault.clone(),
            join: Some(join),
        };
        let channel = ChannelTun {
            to_device,
            from_device,
            cancelled,
            fault,
            authorized,
        };
        Ok((worker, channel))
    }

    pub fn stop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }

    pub fn fault(&self) -> Option<io::ErrorKind> {
        *self.fault.lock().expect("worker fault lock")
    }
}

impl Drop for TunWorker {
    fn drop(&mut self) {
        self.stop();
    }
}

fn retryable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet_forwarder::{
        ForwardError, ForwardingConfig, PacketForwarder, PacketTransport,
    };
    use crate::protocol::{CipherContext, FrameType};
    use crate::r2c_transport::{AddressGrant, R2cTransport};
    use crate::tun::TunConfig;
    use std::collections::{BTreeSet, VecDeque};
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    };
    use std::time::Instant;

    const SID: u64 = 42;
    const CLIENT: [u8; 4] = [10, 77, 0, 2];
    const REMOTE: [u8; 4] = [1, 1, 1, 1];

    #[derive(Default)]
    struct State {
        incoming: VecDeque<Vec<u8>>,
        written: Vec<Vec<u8>>,
        write_attempts: usize,
        packets_read: usize,
        fail_read: bool,
        block_write_once: bool,
        block_writes: bool,
    }
    struct MockIo(Arc<Mutex<State>>);
    impl Read for MockIo {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let mut state = self.0.lock().unwrap();
            if state.fail_read {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            let packet = state
                .incoming
                .pop_front()
                .ok_or(io::ErrorKind::WouldBlock)?;
            state.packets_read += 1;
            buf[..packet.len()].copy_from_slice(&packet);
            Ok(packet.len())
        }
    }
    impl Write for MockIo {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let mut state = self.0.lock().unwrap();
            state.write_attempts += 1;
            if state.block_writes || state.block_write_once {
                state.block_write_once = false;
                return Err(io::ErrorKind::WouldBlock.into());
            }
            state.written.push(buf.to_vec());
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn ip(source: [u8; 4], destination: [u8; 4]) -> Vec<u8> {
        let mut packet = vec![0u8; 24];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&24u16.to_be_bytes());
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&destination);
        packet
    }
    struct Transport {
        authorized: Arc<AtomicBool>,
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
        delivery: R2cTransport,
        cipher: CipherContext,
        sequence: u64,
    }
    impl PacketTransport for Transport {
        fn is_authenticated_session(&self, sid: u64) -> bool {
            sid == SID && self.authorized.load(Ordering::Acquire)
        }
        fn is_allowed_source(&self, sid: u64, packet: &[u8]) -> bool {
            sid == SID && packet[12..16] == CLIENT
        }
        fn session_for_packet(&self, packet: &[u8]) -> Option<u64> {
            (packet[16..20] == CLIENT).then_some(SID)
        }
        fn send_packet(&mut self, sid: u64, packet: &[u8]) -> io::Result<()> {
            if !self.is_authenticated_session(sid) {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
            let frame = self
                .delivery
                .encode_packet(
                    &self.cipher,
                    sid,
                    packet,
                    1,
                    peer,
                    &mut self.sequence,
                    Instant::now(),
                )
                .map_err(|_| io::ErrorKind::InvalidData)?;
            self.sent.lock().unwrap().push(frame.wire);
            Ok(())
        }
    }
    fn setup(
        queue: usize,
    ) -> (
        TunWorker,
        PacketForwarder<Transport, ChannelTun>,
        Arc<Mutex<State>>,
        Arc<AtomicBool>,
        Arc<Mutex<Vec<Vec<u8>>>>,
        CipherContext,
    ) {
        let state = Arc::new(Mutex::new(State::default()));
        let device = TunDevice::with_io(
            &TunConfig {
                name: "mf_test".into(),
                mtu: 1280,
            },
            MockIo(state.clone()),
        )
        .unwrap();
        let (worker, channel) = TunWorker::spawn(device, queue).unwrap();
        let authorized = Arc::new(AtomicBool::new(true));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let cipher = CipherContext {
            key: [9; 32],
            salt: [7; 4],
        };
        let mut delivery = R2cTransport::default();
        delivery.grant = Some(
            AddressGrant::new(Some(Ipv4Addr::from(CLIENT)), None, BTreeSet::from([1])).unwrap(),
        );
        let transport = Transport {
            authorized: authorized.clone(),
            sent: sent.clone(),
            delivery,
            cipher: cipher.clone(),
            sequence: 0,
        };
        let bridge = PacketForwarder::new(
            ForwardingConfig {
                enabled: true,
                max_packet_bytes: 1280,
                max_queue_packets: queue,
                max_queue_bytes: 1280 * queue,
            },
            transport,
            channel,
        )
        .unwrap();
        let mut bridge = bridge;
        bridge.authorize_session(SID).unwrap();
        (worker, bridge, state, authorized, sent, cipher)
    }
    fn wait_until(mut check: impl FnMut() -> bool) {
        for _ in 0..100 {
            if check() {
                return;
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert!(check(), "worker did not advance");
    }

    #[test]
    fn worker_moves_owned_packets_both_ways_and_encodes_r2c() {
        let (mut worker, mut bridge, state, _authorized, sent, cipher) = setup(2);
        state.lock().unwrap().block_write_once = true;
        bridge
            .enqueue_client_packet(SID, ip(CLIENT, REMOTE))
            .unwrap();
        assert!(bridge.drain_to_tun_once().unwrap());
        wait_until(|| state.lock().unwrap().written.len() == 1);
        assert_eq!(state.lock().unwrap().written[0], ip(CLIENT, REMOTE));
        state.lock().unwrap().incoming.push_back(ip(REMOTE, CLIENT));
        wait_until(|| bridge.poll_tun_once().unwrap_or(false));
        assert!(bridge.drain_to_client_once().unwrap());
        let frames = sent.lock().unwrap();
        let (header, payload) = cipher.open_frame(&frames[0]).unwrap();
        assert_eq!(header.frame_type, FrameType::Data);
        assert_eq!(payload, ip(REMOTE, CLIENT));
        drop(frames);
        worker.stop();
    }

    #[test]
    fn worker_rejects_unauthorized_spoofed_overflow_and_disconnect() {
        let (mut worker, mut bridge, state, authorized, sent, _cipher) = setup(1);
        assert!(matches!(
            bridge.enqueue_client_packet(SID, ip(REMOTE, CLIENT)),
            Err(ForwardError::SourceNotAllowed)
        ));
        bridge
            .enqueue_client_packet(SID, ip(CLIENT, REMOTE))
            .unwrap();
        assert!(matches!(
            bridge.enqueue_client_packet(SID, ip(CLIENT, REMOTE)),
            Err(ForwardError::QueueFull)
        ));
        authorized.store(false, Ordering::Release);
        assert!(matches!(
            bridge.drain_to_tun_once(),
            Err(ForwardError::UnauthenticatedSession)
        ));
        assert!(state.lock().unwrap().written.is_empty());
        authorized.store(true, Ordering::Release);
        state
            .lock()
            .unwrap()
            .incoming
            .push_back(ip(REMOTE, [10, 77, 0, 9]));
        wait_until(|| matches!(bridge.poll_tun_once(), Err(ForwardError::NoSessionRoute)));
        assert!(sent.lock().unwrap().is_empty());
        worker.stop();
        assert!(matches!(bridge.poll_tun_once(), Err(ForwardError::Io(_))));
        assert!(bridge.is_cancelled());
    }

    #[test]
    fn worker_cancels_on_device_failure_and_rejects_invalid_limits() {
        let state = Arc::new(Mutex::new(State::default()));
        let device = TunDevice::with_io(
            &TunConfig {
                name: "mf_test".into(),
                mtu: 1280,
            },
            MockIo(state),
        )
        .unwrap();
        assert!(TunWorker::spawn(device, 0).is_err());
        let oversized = TunDevice::with_io(
            &TunConfig {
                name: "mf_big".into(),
                mtu: 65535,
            },
            MockIo(Arc::new(Mutex::new(State::default()))),
        )
        .unwrap();
        assert!(TunWorker::spawn(oversized, 1).is_err());
        let (mut worker, mut bridge, state, _, _, _) = setup(1);
        state.lock().unwrap().fail_read = true;
        wait_until(|| worker.fault().is_some());
        assert!(matches!(bridge.poll_tun_once(), Err(ForwardError::Io(_))));
        assert!(bridge.is_cancelled());
        worker.stop();
    }

    #[test]
    fn revocation_discards_pending_write_even_after_same_id_reauthorization() {
        let (mut worker, mut bridge, state, _, _, _) = setup(2);
        state.lock().unwrap().block_writes = true;
        bridge
            .enqueue_client_packet(SID, ip(CLIENT, REMOTE))
            .unwrap();
        assert!(bridge.drain_to_tun_once().unwrap());
        wait_until(|| state.lock().unwrap().write_attempts > 0);
        bridge.revoke_session(SID);
        bridge.authorize_session(SID).unwrap();
        state.lock().unwrap().block_writes = false;
        let replacement = ip(CLIENT, [8, 8, 8, 8]);
        bridge
            .enqueue_client_packet(SID, replacement.clone())
            .unwrap();
        assert!(bridge.drain_to_tun_once().unwrap());
        wait_until(|| !state.lock().unwrap().written.is_empty());
        worker.stop();
        assert_eq!(state.lock().unwrap().written, vec![replacement]);
    }

    #[test]
    fn revocation_discards_stale_return_packets_before_reassignment() {
        let state = Arc::new(Mutex::new(State::default()));
        let device = TunDevice::with_io(
            &TunConfig {
                name: "mf_stale".into(),
                mtu: INNER_MTU,
            },
            MockIo(state.clone()),
        )
        .unwrap();
        let (mut worker, mut channel) = TunWorker::spawn(device, 2).unwrap();
        channel.authorize_session(SID).unwrap();
        state.lock().unwrap().incoming.push_back(ip(REMOTE, CLIENT));
        wait_until(|| state.lock().unwrap().packets_read == 1);
        channel.revoke_session_with(SID, || state.lock().unwrap().incoming.clear());
        channel.authorize_session(SID).unwrap();
        assert_eq!(
            channel.read_packet().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        worker.stop();
    }

    #[test]
    fn cancellation_discards_blocked_write_and_closes_worker() {
        let (mut worker, mut bridge, state, _, _, _) = setup(1);
        state.lock().unwrap().block_writes = true;
        bridge
            .enqueue_client_packet(SID, ip(CLIENT, REMOTE))
            .unwrap();
        assert!(bridge.drain_to_tun_once().unwrap());
        wait_until(|| state.lock().unwrap().write_attempts > 0);
        bridge.cancel();
        worker.stop();
        state.lock().unwrap().block_writes = false;
        assert!(state.lock().unwrap().written.is_empty());
        assert!(matches!(
            bridge.enqueue_client_packet(SID, ip(CLIENT, REMOTE)),
            Err(ForwardError::Cancelled)
        ));
        assert!(worker.fault().is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires an approved disposable Linux network namespace and /dev/net/tun access"]
    fn namespace_open_nonblocking_worker_and_cancel() {
        let config = TunConfig {
            name: "mf_sprint7".into(),
            mtu: INNER_MTU,
        };
        let (mut worker, mut channel) = TunWorker::open_linux(&config, 4).unwrap();
        assert_eq!(
            channel.read_packet().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        worker.stop();
        assert_eq!(
            channel.read_packet().unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }
}
