//! JULYSES portable encryption core. Application-agnostic by design.
//! The caller supplies a stable context string for cryptographic domain separation.

use aes_gcm::{aead::{Aead, KeyInit, Payload}, Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

#[cfg(not(target_arch = "wasm32"))]
pub mod key_provider;
pub mod session;
#[cfg(not(target_arch = "wasm32"))]
pub use key_provider::{EncryptedFileKeyProvider, KeyMetadata, KeyProvider, MemoryKeyProvider, NativeMasterKeySource};
pub use session::{generate_session_id, PskSessionProvider, SecurePacket, SecureSession, SessionConfig, SessionProvider, SessionRole};

const MAGIC: &[u8; 5] = b"JYSES";
const HEADER: usize = 44;
const SALT: usize = 16;
const NONCE_LEN: usize = 12;
const KEY: usize = 32;
const TAG: usize = 16;
const ITERATIONS: u32 = 3;
const MEMORY_KIB: u32 = 65_536;
const LANES: u32 = 1;
pub const MAX_DATA_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_CONTEXT_BYTES: usize = 1024;
pub const FORMAT_VERSION: u8 = 1;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    #[error("input exceeds configured limit")] TooLarge,
    #[error("invalid envelope")] InvalidEnvelope,
    #[error("unsupported format or KDF parameters")] UnsupportedFormat,
    #[error("invalid context")] InvalidContext,
    #[error("cryptographic operation failed")] CryptoFailure,
    #[error("authentication failed")] AuthenticationFailed,
    #[error("invalid stream sequence")] InvalidStreamSequence,
    #[error("key reference is invalid")] InvalidKeyRef,
    #[error("key was not found")] KeyNotFound,
    #[error("key already exists")] KeyAlreadyExists,
    #[error("key was revoked")] KeyRevoked,
    #[error("key provider is locked")] ProviderLocked,
    #[error("invalid session configuration")] InvalidSessionConfig,
    #[error("session is closed")] SessionClosed,
    #[error("session expired")] SessionExpired,
    #[error("replay or out-of-order packet detected")] ReplayDetected,
    #[error("invalid session packet")] InvalidSessionPacket,
    #[error("persistent key store I/O failed")] StorageFailure,
    #[error("persistent key store is busy; another process holds the lock")] StorageBusy,
}

fn validate_context(context: &[u8]) -> Result<(), Error> {
    if context.is_empty() || context.len() > MAX_CONTEXT_BYTES || context.contains(&0) {
        return Err(Error::InvalidContext);
    }
    Ok(())
}

fn derive(password: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; KEY]>, Error> {
    if password.is_empty() || password.len() > 4096 || salt.len() != SALT {
        return Err(Error::AuthenticationFailed);
    }
    let params = Params::new(MEMORY_KIB, ITERATIONS, LANES, Some(KEY)).map_err(|_| Error::CryptoFailure)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; KEY]);
    argon.hash_password_into(password, salt, &mut key[..]).map_err(|_| Error::CryptoFailure)?;
    Ok(key)
}

/// Encrypt bytes into a portable JULYSES v1 envelope.
/// `context` should identify the data purpose, e.g. `com.example.app/vault/main`.
pub fn encrypt(data: &[u8], password: &[u8], context: &[u8]) -> Result<Vec<u8>, Error> {
    if data.len() > MAX_DATA_BYTES { return Err(Error::TooLarge); }
    validate_context(context)?;
    let mut salt = [0u8; SALT];
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut salt).map_err(|_| Error::CryptoFailure)?;
    getrandom::getrandom(&mut nonce).map_err(|_| Error::CryptoFailure)?;

    let mut header = [0u8; HEADER];
    header[..5].copy_from_slice(MAGIC);
    header[5] = FORMAT_VERSION;
    header[6] = 1; // Argon2id v1.3
    header[7..11].copy_from_slice(&ITERATIONS.to_be_bytes());
    header[11..15].copy_from_slice(&MEMORY_KIB.to_be_bytes());
    header[15] = LANES as u8;
    header[16..32].copy_from_slice(&salt);
    header[32..44].copy_from_slice(&nonce);

    let key = derive(password, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key[..]).map_err(|_| Error::CryptoFailure)?;
    let mut aad = Vec::with_capacity(HEADER + context.len());
    aad.extend_from_slice(&header);
    aad.extend_from_slice(context);
    let ciphertext = cipher.encrypt(Nonce::from_slice(&nonce), Payload { msg: data, aad: &aad })
        .map_err(|_| Error::CryptoFailure)?;
    let mut out = Vec::with_capacity(HEADER + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts a JULYSES v1 envelope. Context mismatch is an authentication failure.
pub fn decrypt(envelope: &[u8], password: &[u8], context: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if envelope.len() > MAX_DATA_BYTES + HEADER + TAG { return Err(Error::TooLarge); }
    validate_context(context)?;
    if envelope.len() < HEADER + TAG || &envelope[..5] != MAGIC { return Err(Error::InvalidEnvelope); }
    let iterations = u32::from_be_bytes(envelope[7..11].try_into().map_err(|_| Error::InvalidEnvelope)?);
    let memory = u32::from_be_bytes(envelope[11..15].try_into().map_err(|_| Error::InvalidEnvelope)?);
    if envelope[5] != FORMAT_VERSION || envelope[6] != 1 || iterations != ITERATIONS || memory != MEMORY_KIB || envelope[15] != LANES as u8 {
        return Err(Error::UnsupportedFormat);
    }
    let salt = &envelope[16..32];
    let nonce = &envelope[32..44];
    let key = derive(password, salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key[..]).map_err(|_| Error::CryptoFailure)?;
    let mut aad = Vec::with_capacity(HEADER + context.len());
    aad.extend_from_slice(&envelope[..HEADER]);
    aad.extend_from_slice(context);
    let plaintext = cipher.decrypt(Nonce::from_slice(nonce), Payload { msg: &envelope[HEADER..], aad: &aad })
        .map_err(|_| Error::AuthenticationFailed)?;
    Ok(Zeroizing::new(plaintext))
}

/// Per-stream AES-256-GCM context. The stream key and nonce prefix are derived
/// once with HKDF-SHA-256 from the caller-provided key material and a random
/// 128-bit stream ID. The sequence is encoded into a 96-bit nonce and must be
/// strictly monotonic for each direction/handle. Context is authenticated as AAD.
pub struct StreamCipher {
    key: Zeroizing<[u8; KEY]>,
    nonce_prefix: Zeroizing<[u8; 4]>,
    next_encrypt: u64,
    next_decrypt: u64,
}

impl StreamCipher {
    pub fn new(master_key: &[u8], stream_id: &[u8], context_prefix: &[u8]) -> Result<Self, Error> {
        if master_key.len() < 16 || master_key.len() > 4096 || stream_id.len() != 16 || context_prefix.is_empty() || context_prefix.len() > 2048 {
            return Err(Error::InvalidContext);
        }
        let hk = Hkdf::<Sha256>::new(Some(stream_id), master_key);
        let mut info = b"JULYSES/STREAM/1".to_vec();
        info.extend_from_slice(context_prefix);
        let mut material = Zeroizing::new([0u8; 36]);
        hk.expand(&info, &mut material[..]).map_err(|_| Error::CryptoFailure)?;
        let mut key = Zeroizing::new([0u8; KEY]);
        key.copy_from_slice(&material[..KEY]);
        let mut nonce_prefix = Zeroizing::new([0u8; 4]);
        nonce_prefix.copy_from_slice(&material[KEY..]);
        info.zeroize();
        Ok(Self { key, nonce_prefix, next_encrypt: 0, next_decrypt: 0 })
    }

    fn nonce(&self, sequence: u64) -> [u8; NONCE_LEN] {
        let mut nonce = [0u8; NONCE_LEN];
        nonce[..4].copy_from_slice(&self.nonce_prefix[..]);
        nonce[4..].copy_from_slice(&sequence.to_be_bytes());
        nonce
    }

    pub fn encrypt_chunk(&mut self, sequence: u64, data: &[u8], context: &[u8]) -> Result<Vec<u8>, Error> {
        if sequence != self.next_encrypt || sequence == u64::MAX { return Err(Error::InvalidStreamSequence); }
        if data.len() > 1024 * 1024 { return Err(Error::TooLarge); }
        validate_context(context)?;
        let nonce = self.nonce(sequence);
        let cipher = Aes256Gcm::new_from_slice(&self.key[..]).map_err(|_| Error::CryptoFailure)?;
        let encrypted = cipher.encrypt(Nonce::from_slice(&nonce), Payload { msg: data, aad: context }).map_err(|_| Error::CryptoFailure)?;
        self.next_encrypt = self.next_encrypt.checked_add(1).ok_or(Error::InvalidStreamSequence)?;
        Ok(encrypted)
    }

    pub fn decrypt_chunk(&mut self, sequence: u64, envelope: &[u8], context: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        if sequence != self.next_decrypt || sequence == u64::MAX { return Err(Error::InvalidStreamSequence); }
        if envelope.len() > 1024 * 1024 + TAG { return Err(Error::TooLarge); }
        validate_context(context)?;
        let nonce = self.nonce(sequence);
        let cipher = Aes256Gcm::new_from_slice(&self.key[..]).map_err(|_| Error::CryptoFailure)?;
        let plain = cipher.decrypt(Nonce::from_slice(&nonce), Payload { msg: envelope, aad: context }).map_err(|_| Error::AuthenticationFailed)?;
        self.next_decrypt = self.next_decrypt.checked_add(1).ok_or(Error::InvalidStreamSequence)?;
        Ok(Zeroizing::new(plain))
    }
}

impl Drop for StreamCipher {
    fn drop(&mut self) {
        self.next_encrypt = 0;
        self.next_decrypt = 0;
    }
}

/// Structural validation only; does not authenticate or decrypt the payload.
pub fn inspect(envelope: &[u8]) -> Result<EnvelopeInfo, Error> {
    if envelope.len() < HEADER + TAG || &envelope[..5] != MAGIC { return Err(Error::InvalidEnvelope); }
    let iterations = u32::from_be_bytes(envelope[7..11].try_into().map_err(|_| Error::InvalidEnvelope)?);
    let memory_kib = u32::from_be_bytes(envelope[11..15].try_into().map_err(|_| Error::InvalidEnvelope)?);
    if envelope[5] != FORMAT_VERSION || envelope[6] != 1 || iterations != ITERATIONS || memory_kib != MEMORY_KIB || envelope[15] != LANES as u8 {
        return Err(Error::UnsupportedFormat);
    }
    Ok(EnvelopeInfo { version: envelope[5], ciphertext_bytes: envelope.len() - HEADER - TAG, kdf: "Argon2id-1.3", cipher: "AES-256-GCM" })
}

pub struct EnvelopeInfo { pub version: u8, pub ciphertext_bytes: usize, pub kdf: &'static str, pub cipher: &'static str }

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn round_trip_and_context_binding() {
        let data = b"portable JULYSES payload";
        let enc = encrypt(data, b"test-password", b"org.example/app/vault").unwrap();
        assert_eq!(&*decrypt(&enc, b"test-password", b"org.example/app/vault").unwrap(), data);
        assert!(matches!(decrypt(&enc, b"test-password", b"other-app"), Err(Error::AuthenticationFailed)));
    }
    #[test] fn rejects_wrong_password_and_tampering() {
        let mut enc = encrypt(b"secret", b"test-password", b"test/context").unwrap();
        assert!(matches!(decrypt(&enc, b"wrong-password", b"test/context"), Err(Error::AuthenticationFailed)));
        enc[20] ^= 1;
        assert!(matches!(decrypt(&enc, b"test-password", b"test/context"), Err(Error::AuthenticationFailed)));
    }
    #[test] fn stream_cipher_roundtrip_sequence_and_context_binding() {
        let stream_id = [7u8; 16];
        let mut sender = StreamCipher::new(b"a sufficiently long test key", &stream_id, b"tenant/domain/resource").unwrap();
        let mut receiver = StreamCipher::new(b"a sufficiently long test key", &stream_id, b"tenant/domain/resource").unwrap();
        let enc = sender.encrypt_chunk(0, b"stream chunk", b"resource/chunk/0").unwrap();
        assert_eq!(&*receiver.decrypt_chunk(0, &enc, b"resource/chunk/0").unwrap(), b"stream chunk");
        assert!(matches!(sender.encrypt_chunk(0, b"replay", b"resource/chunk/0"), Err(Error::InvalidStreamSequence)));
        assert!(matches!(receiver.decrypt_chunk(1, &enc, b"resource/chunk/1"), Err(Error::AuthenticationFailed)));
    }
    #[test] fn inspect_is_not_authentication() {
        let enc = encrypt(b"x", b"test-password", b"test/context").unwrap();
        let info = inspect(&enc).unwrap();
        assert_eq!(info.version, 1);
        assert_eq!(info.cipher, "AES-256-GCM");
    }

    #[test] fn opaque_key_provider_encrypts_and_binds_context() {
        let keys = MemoryKeyProvider::new();
        keys.create_key("app/data", "data-encryption").unwrap();
        let encrypted = keys.encrypt("app/data", b"secret", b"tenant-a/resource-1").unwrap();
        assert_eq!(&*keys.decrypt("app/data", &encrypted, b"tenant-a/resource-1").unwrap(), b"secret");
        assert!(matches!(keys.decrypt("app/data", &encrypted, b"tenant-b/resource-1"), Err(Error::AuthenticationFailed)));
        assert!(!keys.describe("app/data").unwrap().exportable);
    }

    #[test] fn key_provider_derives_directional_keys_and_revokes() {
        let keys = MemoryKeyProvider::new();
        keys.create_key("root", "session-root").unwrap();
        keys.derive_key("root", "derived", b"salt-123456789012", b"JULYSES/test", "derived").unwrap();
        assert!(keys.describe("derived").is_ok());
        keys.revoke("derived").unwrap();
        assert!(matches!(keys.encrypt("derived", b"x", b"ctx"), Err(Error::KeyRevoked)));
    }

    #[test] fn key_provider_wrap_import_and_rotation() {
        // The test provisioner gives source and destination the same wrapping key.
        let wrapping_material = [0x33u8; 32];
        let src2 = MemoryKeyProvider::new();
        let dst2 = MemoryKeyProvider::new();
        src2.provision_for_test("wrapping", "key-wrapping", wrapping_material);
        dst2.provision_for_test("wrapping", "key-wrapping", wrapping_material);
        src2.provision_for_test("data/v1", "data-encryption", [0x44u8; 32]);
        let wrapped = src2.wrap_key("data/v1", "wrapping", b"backup/keyring/v1").unwrap();
        assert!(matches!(dst2.import_wrapped_key("wrapping", "data/v1", &wrapped, b"backup/keyring/other", "data-encryption"), Err(Error::AuthenticationFailed)));
        dst2.import_wrapped_key("wrapping", "data/v1", &wrapped, b"backup/keyring/v1", "data-encryption").unwrap();
        let sample = dst2.encrypt("data/v1", b"payload", b"record/1").unwrap();
        assert_eq!(&*dst2.decrypt("data/v1", &sample, b"record/1").unwrap(), b"payload");
        let rotated = src2.rotate_key("data/v1", "data/v2").unwrap();
        assert_eq!(rotated.version, 2);
        assert!(src2.describe("wrapping").is_ok());
    }

    #[test] fn key_provider_lock_blocks_operations() {
        let keys = MemoryKeyProvider::new();
        keys.create_key("root", "root").unwrap();
        keys.lock();
        assert!(matches!(keys.encrypt("root", b"x", b"ctx"), Err(Error::ProviderLocked)));
        keys.unlock();
        assert!(keys.encrypt("root", b"x", b"ctx").is_ok());
    }

    #[test] fn generated_session_ids_are_nonzero() {
        let id = generate_session_id().unwrap();
        assert!(id.iter().any(|byte| *byte != 0));
    }

    #[test] fn session_rejects_zero_id_and_tenant_mismatch() {
        use std::sync::Arc;
        use std::time::Duration;
        let root = [0x6bu8; 32];
        let a = MemoryKeyProvider::new();
        let b = MemoryKeyProvider::new();
        a.provision_for_test("root", "session-root", root);
        b.provision_for_test("root", "session-root", root);
        let pa: Arc<dyn KeyProvider> = a.clone();
        let pb: Arc<dyn KeyProvider> = b.clone();
        let provider_a = PskSessionProvider::new(pa);
        let provider_b = PskSessionProvider::new(pb);
        let invalid = SessionConfig { session_id: [0u8; 16], local_id: "client".into(), peer_id: "server".into(), tenant_id: "tenant".into(), security_domain_id: "domain".into(), root_key_ref: "root".into(), role: SessionRole::Initiator, ttl: Duration::from_secs(30) };
        assert!(matches!(provider_a.establish(invalid), Err(Error::InvalidSessionConfig)));
        let mut client = provider_a.establish(SessionConfig { session_id: [8u8; 16], local_id: "client".into(), peer_id: "server".into(), tenant_id: "tenant-a".into(), security_domain_id: "domain".into(), root_key_ref: "root".into(), role: SessionRole::Initiator, ttl: Duration::from_secs(30) }).unwrap();
        let mut wrong_tenant = provider_b.establish(SessionConfig { session_id: [8u8; 16], local_id: "server".into(), peer_id: "client".into(), tenant_id: "tenant-b".into(), security_domain_id: "domain".into(), root_key_ref: "root".into(), role: SessionRole::Responder, ttl: Duration::from_secs(30) }).unwrap();
        let packet = client.protect(b"tenant-bound").unwrap();
        assert!(matches!(wrong_tenant.unprotect(&packet), Err(Error::AuthenticationFailed)));
    }

    #[test] fn psk_session_roundtrip_and_replay_protection() {
        use std::sync::Arc;
        use std::time::Duration;
        let keys_a = MemoryKeyProvider::new();
        let keys_b = MemoryKeyProvider::new();
        let provisioned = [0x5au8; 32];
        keys_a.provision_for_test("shared/root", "pre-shared-session-root", provisioned);
        keys_b.provision_for_test("shared/root", "pre-shared-session-root", provisioned);
        let provider_keys_a: Arc<dyn KeyProvider> = keys_a.clone();
        let provider_keys_b: Arc<dyn KeyProvider> = keys_b.clone();
        let provider_a = PskSessionProvider::new(provider_keys_a);
        let provider_b = PskSessionProvider::new(provider_keys_b);
        let config_a = SessionConfig { session_id: [9u8; 16], local_id: "client-a".into(), peer_id: "server-b".into(), tenant_id: "tenant-a".into(), security_domain_id: "domain-a".into(), root_key_ref: "shared/root".into(), role: SessionRole::Initiator, ttl: Duration::from_secs(900) };
        let config_b = SessionConfig { session_id: [9u8; 16], local_id: "server-b".into(), peer_id: "client-a".into(), tenant_id: "tenant-a".into(), security_domain_id: "domain-a".into(), root_key_ref: "shared/root".into(), role: SessionRole::Responder, ttl: Duration::from_secs(900) };
        let mut a = provider_a.establish(config_a).unwrap();
        let mut b = provider_b.establish(config_b).unwrap();
        let packet = a.protect(b"hello peer").unwrap();
        assert_eq!(b.unprotect(&packet).unwrap(), b"hello peer");
        assert!(matches!(b.unprotect(&packet), Err(Error::ReplayDetected)));
        let response = b.protect(b"hello client").unwrap();
        assert_eq!(a.unprotect(&response).unwrap(), b"hello client");
        a.close().unwrap();
        assert!(matches!(a.protect(b"closed"), Err(Error::SessionClosed)));
    }

    #[test]
    fn wrapped_key_can_be_rebound_to_a_new_reference() {
        let material = [0x22u8; 32];
        let source = MemoryKeyProvider::new();
        let target = MemoryKeyProvider::new();
        source.provision_for_test("wrapping", "key-wrapping", material);
        target.provision_for_test("wrapping", "key-wrapping", material);
        source.provision_for_test("old/ref", "data-encryption", [0x77u8; 32]);
        let wrapped = source.wrap_key("old/ref", "wrapping", b"migration/v1").unwrap();
        target.import_wrapped_key("wrapping", "new/ref", &wrapped, b"migration/v1", "data-encryption").unwrap();
        let cipher = target.encrypt("new/ref", b"migrated", b"record/1").unwrap();
        assert_eq!(&*target.decrypt("new/ref", &cipher, b"record/1").unwrap(), b"migrated");
        assert!(matches!(target.import_wrapped_key("wrapping", "bad/ref", &wrapped, b"wrong-context", "data-encryption"), Err(Error::AuthenticationFailed)));
    }

    #[test]
    fn encrypted_file_provider_persists_keys_and_rejects_wrong_master() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let name = format!("julyses-native-key-store-{}-{}.jks", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let path = std::env::temp_dir().join(name);
        let master = [0x91u8; 32];
        {
            let provider = EncryptedFileKeyProvider::open(&path, Zeroizing::new(master), b"test-store").unwrap();
            provider.create_key("records/key-1", "record-encryption").unwrap();
            let envelope = provider.encrypt("records/key-1", b"persistent secret", b"tenant-a/record-1").unwrap();
            assert_eq!(&*provider.decrypt("records/key-1", &envelope, b"tenant-a/record-1").unwrap(), b"persistent secret");
        }
        {
            let provider = EncryptedFileKeyProvider::open(&path, Zeroizing::new(master), b"test-store").unwrap();
            assert_eq!(provider.describe("records/key-1").unwrap().purpose, "record-encryption");
        }
        let wrong_master = EncryptedFileKeyProvider::open(&path, Zeroizing::new([0x92u8; 32]), b"test-store");
        assert!(matches!(wrong_master, Err(Error::AuthenticationFailed)));
        let mut stored = std::fs::read(&path).unwrap();
        assert!(!stored.windows(b"record-encryption".len()).any(|w| w == b"record-encryption"));
        let last = stored.len() - 1;
        stored[last] ^= 0x80;
        std::fs::write(&path, stored).unwrap();
        let tampered = EncryptedFileKeyProvider::open(&path, Zeroizing::new(master), b"test-store");
        assert!(matches!(tampered, Err(Error::AuthenticationFailed)));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn encrypted_file_provider_binds_store_identity_and_lock_state() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(1000);
        let name = format!("julyses-native-key-store-{}-{}.jks", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let path = std::env::temp_dir().join(name);
        let provider = EncryptedFileKeyProvider::open(&path, Zeroizing::new([0x31u8; 32]), b"store-a").unwrap();
        provider.create_key("root", "session-root").unwrap();
        provider.lock();
        assert!(matches!(provider.describe("root"), Err(Error::ProviderLocked)));
        provider.unlock();
        assert!(provider.describe("root").is_ok());
        let other_scope = EncryptedFileKeyProvider::open(&path, Zeroizing::new([0x31u8; 32]), b"store-b");
        assert!(matches!(other_scope, Err(Error::AuthenticationFailed)));
        let _ = std::fs::remove_file(&path);
    }


    #[test]
    fn session_packet_transport_frame_roundtrip_and_bounds() {
        let packet = SecurePacket { protocol: "JULYSES/SESSION/1", session_id: [0x42u8; 16], sequence: 7, direction: "i2r", envelope: vec![1, 2, 3, 4] };
        let encoded = packet.encode().unwrap();
        let decoded = SecurePacket::decode(&encoded).unwrap();
        assert_eq!(decoded.session_id, packet.session_id);
        assert_eq!(decoded.sequence, packet.sequence);
        assert_eq!(decoded.direction, packet.direction);
        assert_eq!(decoded.envelope, packet.envelope);
        let mut malformed = encoded;
        malformed[28] = 9;
        assert!(matches!(SecurePacket::decode(&malformed), Err(Error::InvalidSessionPacket)));
    }

}
