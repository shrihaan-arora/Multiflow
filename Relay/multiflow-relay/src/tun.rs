#![cfg_attr(not(test), allow(dead_code))] // Packet I/O is reserved for the future forwarding loop.

//! Optional Linux TUN packet I/O foundation. Opening a device does not configure
//! its address, routes, DNS, or forwarding; the UDP relay does not use it yet.

use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{self, Read, Write};

const MAX_INTERFACE_NAME_BYTES: usize = 15; // Linux IFNAMSIZ includes a trailing NUL.
const MIN_MTU: usize = 1280;
const MAX_MTU: usize = 65535;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct TunConfig {
    pub name: String,
    pub mtu: usize,
}

impl TunConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.name.is_empty()
            || self.name.len() > MAX_INTERFACE_NAME_BYTES
            || !self
                .name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
        {
            return Err("tun.name must be 1-15 ASCII letters, digits, '_' or '-'".into());
        }
        if !(MIN_MTU..=MAX_MTU).contains(&self.mtu) {
            return Err("tun.mtu must be between 1280 and 65535".into());
        }
        Ok(())
    }
}

pub(crate) struct TunDevice<I: Read + Write> {
    io: I,
    mtu: usize,
}

impl<I: Read + Write> TunDevice<I> {
    pub(crate) fn mtu(&self) -> usize {
        self.mtu
    }

    pub(crate) fn with_io(config: &TunConfig, io: I) -> Result<Self, String> {
        config.validate()?;
        Ok(Self {
            io,
            mtu: config.mtu,
        })
    }

    /// Reads one packet. TUN is packet-oriented, so an interrupted read may be
    /// retried, but a short write must never be retried as another packet.
    pub fn read_packet(&mut self) -> io::Result<Vec<u8>> {
        let mut packet = vec![0u8; self.mtu + 1];
        let len = loop {
            match self.io.read(&mut packet) {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                result => break result?,
            }
        };
        if len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "TUN device closed",
            ));
        }
        packet.truncate(len);
        validate_ip_packet(&packet, self.mtu)
            .map_err(|message| io::Error::new(io::ErrorKind::InvalidData, message))?;
        Ok(packet)
    }

    pub fn write_packet(&mut self, packet: &[u8]) -> io::Result<()> {
        validate_ip_packet(packet, self.mtu)
            .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
        let written = self.io.write(packet)?;
        if written != packet.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                format!("TUN short write: {written} of {} bytes", packet.len()),
            ));
        }
        Ok(())
    }
}

pub(crate) fn validate_ip_packet(packet: &[u8], mtu: usize) -> Result<(), &'static str> {
    if packet.is_empty() || packet.len() > mtu {
        return Err("IP packet is empty or exceeds configured TUN MTU");
    }
    match packet[0] >> 4 {
        4 => {
            if packet.len() < 20 {
                return Err("truncated IPv4 header");
            }
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if header_len < 20 || header_len > packet.len() || total_len != packet.len() {
                return Err("invalid IPv4 header or total length");
            }
        }
        6 => {
            if packet.len() < 40 {
                return Err("truncated IPv6 header");
            }
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            if payload_len + 40 != packet.len() {
                return Err("invalid IPv6 payload length (jumbograms unsupported)");
            }
        }
        _ => return Err("TUN packet is not IPv4 or IPv6"),
    }
    Ok(())
}

#[cfg(target_os = "linux")]
impl TunDevice<File> {
    /// For the cancellable worker only. Does not configure addresses or routes.
    pub fn open_nonblocking(config: &TunConfig) -> io::Result<Self> {
        use std::os::fd::AsRawFd;
        if config.mtu != 1280 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "worker requires 1280-byte inner MTU",
            ));
        }
        let device = Self::open(config)?;
        let fd = device.io.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(device)
    }

    pub fn open(config: &TunConfig) -> io::Result<Self> {
        use std::os::fd::AsRawFd;

        config
            .validate()
            .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")?;
        let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
        for (slot, byte) in request.ifr_name.iter_mut().zip(config.name.bytes()) {
            *slot = byte as libc::c_char;
        }
        request.ifr_ifru.ifru_flags =
            (libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_TUN_EXCL) as libc::c_short;
        let result = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF as _, &mut request) };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        Self::with_io(config, file)
            .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))
    }
}

#[cfg(not(target_os = "linux"))]
impl TunDevice<File> {
    pub fn open(_config: &TunConfig) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TUN devices are supported only on Linux",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    struct MockPacketIo {
        incoming: VecDeque<Vec<u8>>,
        outgoing: Vec<Vec<u8>>,
        write_limit: Option<usize>,
    }

    impl MockPacketIo {
        fn new(incoming: Vec<Vec<u8>>) -> Self {
            Self {
                incoming: incoming.into(),
                outgoing: Vec::new(),
                write_limit: None,
            }
        }
    }

    impl Read for MockPacketIo {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let packet = self.incoming.pop_front().unwrap_or_default();
            let len = packet.len().min(buf.len());
            buf[..len].copy_from_slice(&packet[..len]);
            Ok(len)
        }
    }

    impl Write for MockPacketIo {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let len = self.write_limit.unwrap_or(buf.len()).min(buf.len());
            self.outgoing.push(buf[..len].to_vec());
            Ok(len)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn config() -> TunConfig {
        TunConfig {
            name: "mf_tun0".into(),
            mtu: 1280,
        }
    }

    fn ipv4() -> Vec<u8> {
        let mut packet = vec![0u8; 20];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&20u16.to_be_bytes());
        packet
    }

    fn ipv6() -> Vec<u8> {
        let mut packet = vec![0u8; 44];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&4u16.to_be_bytes());
        packet
    }

    #[test]
    fn config_rejects_unsafe_names_and_mtu() {
        for name in ["", "../../tun", "tun name", "abcdefghijklmnop", "tün"] {
            assert!(TunConfig {
                name: name.into(),
                mtu: 1280
            }
            .validate()
            .is_err());
        }
        for mtu in [0, 1279, 65536] {
            assert!(TunConfig {
                name: "tun0".into(),
                mtu
            }
            .validate()
            .is_err());
        }
        assert!(config().validate().is_ok());
    }

    #[test]
    fn reads_and_writes_ipv4_and_ipv6_packets() {
        let v4 = ipv4();
        let v6 = ipv6();
        let mut device =
            TunDevice::with_io(&config(), MockPacketIo::new(vec![v4.clone(), v6.clone()])).unwrap();
        assert_eq!(device.read_packet().unwrap(), v4);
        assert_eq!(device.read_packet().unwrap(), v6);
        device.write_packet(&v4).unwrap();
        device.write_packet(&v6).unwrap();
        assert_eq!(device.io.outgoing, vec![v4, v6]);
    }

    #[test]
    fn rejects_malformed_and_oversize_packets() {
        let mut bad_v4 = ipv4();
        bad_v4[2..4].copy_from_slice(&21u16.to_be_bytes());
        let mut bad_v6 = ipv6();
        bad_v6[4..6].copy_from_slice(&5u16.to_be_bytes());
        let oversized = vec![0x45; 1281];
        for packet in [bad_v4, bad_v6, oversized, vec![0x10]] {
            let mut device =
                TunDevice::with_io(&config(), MockPacketIo::new(vec![packet.clone()])).unwrap();
            assert_eq!(
                device.read_packet().unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert_eq!(
                device.write_packet(&packet).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
            assert!(device.io.outgoing.is_empty());
        }
    }

    #[test]
    fn short_write_is_an_error_and_is_not_retried() {
        let mut io = MockPacketIo::new(vec![]);
        io.write_limit = Some(4);
        let mut device = TunDevice::with_io(&config(), io).unwrap();
        assert_eq!(
            device.write_packet(&ipv4()).unwrap_err().kind(),
            io::ErrorKind::WriteZero
        );
        assert_eq!(device.io.outgoing.len(), 1);
    }

    #[test]
    fn closed_device_is_reported() {
        let mut device = TunDevice::with_io(&config(), MockPacketIo::new(vec![])).unwrap();
        assert_eq!(
            device.read_packet().unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
}
