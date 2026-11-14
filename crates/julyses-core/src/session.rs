//! Session provider contract and a PSK traffic-protection reference provider.
//!
//! Both peers must already be provisioned with the same root key and agree on
//! session parameters out of band. The provider derives direction-separated
//! traffic keys and authenticates packets; it is not a network handshake and
//! does NOT provide forward secrecy. General network use requires a reviewed
//! ephemeral key-agreement protocol (e.g. Noise) and trusted peer identities.

use std::sync::Arc;
use std::time::{Duration, Instant};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;
use getrandom::getrandom;

use crate::key_provider::KeyProvider;
use crate::Error;

const MAX_ID: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionRole { Initiator, Responder }

#[derive(Clone, Debug)]
pub struct SessionConfig {
    pub session_id: [u8; 16],
    pub local_id: String,
    pub peer_id: String,
    pub tenant_id: String,
    pub security_domain_id: String,
    pub root_key_ref: String,
    pub role: SessionRole,
    pub ttl: Duration,
}

pub trait SessionProvider: Send + Sync {
    fn establish(&self, config: SessionConfig) -> Result<SecureSession, Error>;
}

/// Generate a cryptographically random 128-bit session identifier.
pub fn generate_session_id() -> Result<[u8; 16], Error> {
    let mut id = [0u8; 16];
    getrandom(&mut id).map_err(|_| Error::CryptoFailure)?;
    if id.iter().all(|byte| *byte == 0) { return Err(Error::CryptoFailure); }
    Ok(id)
}

/// PSK-backed provider. Both peers must be provisioned with the same root key
/// under their local `root_key_ref`, and must agree on session_id and identities.
pub struct PskSessionProvider {
    keys: Arc<dyn KeyProvider>,
}

impl PskSessionProvider {
    pub fn new(keys: Arc<dyn KeyProvider>) -> Self { Self { keys } }
}

impl SessionProvider for PskSessionProvider {
    fn establish(&self, config: SessionConfig) -> Result<SecureSession, Error> {
        validate_id(&config.local_id)?;
        validate_id(&config.peer_id)?;
        validate_id(&config.tenant_id)?;
        validate_id(&config.security_domain_id)?;
        let root_metadata = self.keys.describe(&config.root_key_ref)?;
        if root_metadata.revoked || (root_metadata.purpose != "session-root" && root_metadata.purpose != "pre-shared-session-root") {
            return Err(Error::InvalidSessionConfig);
        }
        if config.session_id.iter().all(|byte| *byte == 0) || config.local_id == config.peer_id || config.ttl.is_zero() || config.ttl > Duration::from_secs(24 * 60 * 60) {
            return Err(Error::InvalidSessionConfig);
        }
        let (initiator, responder, send_label, receive_label) = match config.role {
            SessionRole::Initiator => (config.local_id.as_str(), config.peer_id.as_str(), b"i2r".as_slice(), b"r2i".as_slice()),
            SessionRole::Responder => (config.peer_id.as_str(), config.local_id.as_str(), b"r2i".as_slice(), b"i2r".as_slice()),
        };
        let sid = hex(&config.session_id);
        let scope = format!("{}|{}", config.tenant_id, config.security_domain_id);
        let mut scope_hash = Sha256::new();
        scope_hash.update(b"JULYSES/SESSION/KEYREF/1|");
        scope_hash.update(scope.as_bytes());
        scope_hash.update(config.session_id);
        let base = format!("julyses/session/{sid}/{}", hex(&scope_hash.finalize()));
        let send_ref = format!("{base}/{}", std::str::from_utf8(send_label).map_err(|_| Error::CryptoFailure)?);
        let receive_ref = format!("{base}/{}", std::str::from_utf8(receive_label).map_err(|_| Error::CryptoFailure)?);
        let salt = config.session_id;
        let mut info = b"JULYSES/SESSION/PSK/1|".to_vec();
        info.extend_from_slice(config.tenant_id.as_bytes()); info.push(b'|');
        info.extend_from_slice(config.security_domain_id.as_bytes()); info.push(b'|');
        info.extend_from_slice(initiator.as_bytes()); info.push(b'|'); info.extend_from_slice(responder.as_bytes());
        let mut send_info = info.clone(); send_info.extend_from_slice(b"|i2r");
        let mut receive_info = info; receive_info.extend_from_slice(b"|r2i");
        let i2r_ref = format!("{base}/i2r");
        let r2i_ref = format!("{base}/r2i");
        self.keys.derive_key(&config.root_key_ref, &i2r_ref, &salt, &send_info, "session-traffic-i2r")?;
        if let Err(error) = self.keys.derive_key(&config.root_key_ref, &r2i_ref, &salt, &receive_info, "session-traffic-r2i") {
            let _ = self.keys.revoke(&i2r_ref);
            return Err(error);
        }
        let (send_key_ref, receive_key_ref) = match config.role {
            SessionRole::Initiator => (send_ref, receive_ref),
            SessionRole::Responder => (send_ref, receive_ref),
        };
        Ok(SecureSession {
            keys: Arc::clone(&self.keys), session_id: config.session_id, local_id: config.local_id,
            peer_id: config.peer_id, tenant_id: config.tenant_id, security_domain_id: config.security_domain_id,
            role: config.role, send_key_ref, receive_key_ref,
            tx_sequence: 0, rx_sequence: 0, expires_at: Instant::now() + config.ttl, closed: false,
        })
    }
}

pub struct SecurePacket {
    pub protocol: &'static str,
    pub session_id: [u8; 16],
    pub sequence: u64,
    pub direction: &'static str,
    pub envelope: Vec<u8>,
}

impl SecurePacket {
    /// Serialize a session packet for transport. The outer frame is bounded and
    /// versioned; the encrypted envelope remains authenticated by the session.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        const MAX_ENVELOPE: usize = 16 * 1024 * 1024 + 64;
        if self.protocol != "JULYSES/SESSION/1"
            || self.session_id.iter().all(|byte| *byte == 0)
            || self.sequence == u64::MAX
            || self.envelope.len() < 16
            || self.envelope.len() > MAX_ENVELOPE
        {
            return Err(Error::InvalidSessionPacket);
        }
        let direction = match self.direction { "i2r" => 1u8, "r2i" => 2u8, _ => return Err(Error::InvalidSessionPacket) };
        let mut out = Vec::with_capacity(4 + 16 + 8 + 1 + 4 + self.envelope.len());
        out.extend_from_slice(b"JSP1");
        out.extend_from_slice(&self.session_id);
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.push(direction);
        out.extend_from_slice(&(self.envelope.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.envelope);
        Ok(out)
    }

    /// Parse a transport frame. This validates framing only; authentication is
    /// performed by `SecureSession::unprotect`.
    pub fn decode(input: &[u8]) -> Result<Self, Error> {
        const HEADER: usize = 4 + 16 + 8 + 1 + 4;
        const MAX_ENVELOPE: usize = 16 * 1024 * 1024 + 64;
        if input.len() < HEADER || &input[..4] != b"JSP1" { return Err(Error::InvalidSessionPacket); }
        let sequence = u64::from_be_bytes(input[20..28].try_into().map_err(|_| Error::InvalidSessionPacket)?);
        let direction = match input[28] { 1 => "i2r", 2 => "r2i", _ => return Err(Error::InvalidSessionPacket) };
        let length = u32::from_be_bytes(input[29..33].try_into().map_err(|_| Error::InvalidSessionPacket)?) as usize;
        if length < 16 || length > MAX_ENVELOPE || input.len() != HEADER + length { return Err(Error::InvalidSessionPacket); }
        let mut session_id = [0u8; 16];
        session_id.copy_from_slice(&input[4..20]);
        if session_id.iter().all(|byte| *byte == 0) || sequence == u64::MAX {
            return Err(Error::InvalidSessionPacket);
        }
        Ok(Self { protocol: "JULYSES/SESSION/1", session_id, sequence, direction, envelope: input[HEADER..].to_vec() })
    }
}

pub struct SecureSession {
    keys: Arc<dyn KeyProvider>,
    session_id: [u8; 16],
    local_id: String,
    peer_id: String,
    tenant_id: String,
    security_domain_id: String,
    role: SessionRole,
    send_key_ref: String,
    receive_key_ref: String,
    tx_sequence: u64,
    rx_sequence: u64,
    expires_at: Instant,
    closed: bool,
}

impl SecureSession {
    pub fn id(&self) -> String { hex(&self.session_id) }
    pub fn peer_id(&self) -> &str { &self.peer_id }

    pub fn protect(&mut self, plaintext: &[u8]) -> Result<SecurePacket, Error> {
        self.ensure_active()?;
        if self.tx_sequence == u64::MAX { return Err(Error::InvalidStreamSequence); }
        let sequence = self.tx_sequence;
        let direction = match self.role { SessionRole::Initiator => "i2r", SessionRole::Responder => "r2i" };
        let context = self.context(direction, sequence);
        let envelope = self.keys.encrypt(&self.send_key_ref, plaintext, &context)?;
        self.tx_sequence = self.tx_sequence.checked_add(1).ok_or(Error::InvalidStreamSequence)?;
        Ok(SecurePacket { protocol: "JULYSES/SESSION/1", session_id: self.session_id, sequence, direction, envelope })
    }

    pub fn unprotect(&mut self, packet: &SecurePacket) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.ensure_active()?;
        if packet.protocol != "JULYSES/SESSION/1" || packet.session_id != self.session_id || packet.sequence != self.rx_sequence {
            return Err(Error::ReplayDetected);
        }
        let expected_direction = match self.role { SessionRole::Initiator => "r2i", SessionRole::Responder => "i2r" };
        if packet.direction != expected_direction { return Err(Error::InvalidSessionPacket); }
        let context = self.context(expected_direction, packet.sequence);
        let plaintext = self.keys.decrypt(&self.receive_key_ref, &packet.envelope, &context)?;
        self.rx_sequence = self.rx_sequence.checked_add(1).ok_or(Error::InvalidStreamSequence)?;
        Ok(plaintext)
    }

    pub fn close(&mut self) -> Result<(), Error> {
        if self.closed { return Ok(()); }
        self.closed = true;
        // Derived keys are session-scoped; revoke them on explicit close.
        let a = self.keys.revoke(&self.send_key_ref);
        let b = self.keys.revoke(&self.receive_key_ref);
        a.and(b)
    }

    fn ensure_active(&self) -> Result<(), Error> {
        if self.closed { return Err(Error::SessionClosed); }
        if Instant::now() >= self.expires_at { return Err(Error::SessionExpired); }
        Ok(())
    }

    fn context(&self, direction: &str, sequence: u64) -> Vec<u8> {
        let (initiator, responder) = match self.role {
            SessionRole::Initiator => (self.local_id.as_str(), self.peer_id.as_str()),
            SessionRole::Responder => (self.peer_id.as_str(), self.local_id.as_str()),
        };
        format!("JULYSES/SESSION/1|{}|{}|{}|{}|{}|{}|{}", self.tenant_id, self.security_domain_id, hex(&self.session_id), initiator, responder, direction, sequence).into_bytes()
    }
}

impl Drop for SecureSession {
    fn drop(&mut self) { let _ = self.close(); }
}

fn validate_id(value: &str) -> Result<(), Error> {
    if value.is_empty() || value.len() > MAX_ID || value.contains('\0') || value.contains('|') { Err(Error::InvalidSessionConfig) } else { Ok(()) }
}
fn hex(data: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for byte in data { out.push(H[(byte >> 4) as usize] as char); out.push(H[(byte & 0xf) as usize] as char); }
    out
}

#[cfg(test)]
mod packet_validation_tests {
    use super::*;

    #[test]
    fn packet_decode_rejects_truncated_and_empty_envelopes() {
        let mut frame = vec![0u8; 33];
        frame[..4].copy_from_slice(b"JSP1");
        frame[28] = 1;
        assert!(matches!(SecurePacket::decode(&frame), Err(Error::InvalidSessionPacket)));
        frame[29..33].copy_from_slice(&16u32.to_be_bytes());
        assert!(matches!(SecurePacket::decode(&frame), Err(Error::InvalidSessionPacket)));
    }

    #[test]
    fn packet_decode_rejects_trailing_bytes_and_unknown_direction() {
        let mut frame = vec![0u8; 33 + 16];
        frame[..4].copy_from_slice(b"JSP1");
        frame[28] = 3;
        frame[29..33].copy_from_slice(&16u32.to_be_bytes());
        assert!(matches!(SecurePacket::decode(&frame), Err(Error::InvalidSessionPacket)));
        frame[28] = 1;
        frame.push(0);
        assert!(matches!(SecurePacket::decode(&frame), Err(Error::InvalidSessionPacket)));
    }

    #[test]
    fn packet_roundtrip_preserves_transport_fields() {
        let packet = SecurePacket {
            protocol: "JULYSES/SESSION/1",
            session_id: [0x42; 16],
            sequence: 17,
            direction: "i2r",
            envelope: vec![0xA5; 16],
        };
        let encoded = packet.encode().unwrap();
        let decoded = SecurePacket::decode(&encoded).unwrap();
        assert_eq!(decoded.session_id, packet.session_id);
        assert_eq!(decoded.sequence, packet.sequence);
        assert_eq!(decoded.direction, packet.direction);
        assert_eq!(decoded.envelope, packet.envelope);
    }

    #[test]
    fn packet_decode_rejects_zero_session_id_and_terminal_sequence() {
        let mut frame = vec![0u8; 33 + 16];
        frame[..4].copy_from_slice(b"JSP1");
        frame[28] = 1;
        frame[29..33].copy_from_slice(&16u32.to_be_bytes());
        assert!(matches!(SecurePacket::decode(&frame), Err(Error::InvalidSessionPacket)));
        frame[4] = 1;
        frame[20..28].copy_from_slice(&u64::MAX.to_be_bytes());
        assert!(matches!(SecurePacket::decode(&frame), Err(Error::InvalidSessionPacket)));
    }
}
