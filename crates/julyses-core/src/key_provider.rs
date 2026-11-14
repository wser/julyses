//! Opaque-key provider contract and a non-persistent reference implementation.
//!
//! Production providers should delegate key custody to an OS keystore, TPM,
//! Secure Enclave, HSM, or another protected key service. This module never
//! exposes a key-export operation.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use fs2::FileExt;

use aes_gcm::{aead::{Aead, KeyInit, Payload}, Aes256Gcm, Nonce};
use getrandom::getrandom;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::Error;

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const ENVELOPE_MAGIC: &[u8; 4] = b"JYK2";
const LEGACY_ENVELOPE_MAGIC: &[u8; 4] = b"JYK1";
const WRAP_MAGIC: &[u8; 4] = b"JWK2";
const MAX_KEY_REF: usize = 256;
const MAX_CONTEXT: usize = 2048;
const MAX_PAYLOAD: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyMetadata {
    pub key_ref: String,
    pub algorithm: &'static str,
    pub purpose: String,
    pub version: u32,
    pub exportable: bool,
    pub revoked: bool,
}

/// Provider contract. Key material is never returned to the caller.
pub trait KeyProvider: Send + Sync {
    fn create_key(&self, key_ref: &str, purpose: &str) -> Result<KeyMetadata, Error>;
    fn derive_key(&self, parent_ref: &str, derived_ref: &str, salt: &[u8], info: &[u8], purpose: &str) -> Result<KeyMetadata, Error>;
    fn rotate_key(&self, old_ref: &str, new_ref: &str) -> Result<KeyMetadata, Error>;
    fn wrap_key(&self, key_ref: &str, wrapping_key_ref: &str, context: &[u8]) -> Result<Vec<u8>, Error>;
    fn import_wrapped_key(&self, wrapping_key_ref: &str, new_key_ref: &str, envelope: &[u8], context: &[u8], purpose: &str) -> Result<KeyMetadata, Error>;
    fn encrypt(&self, key_ref: &str, plaintext: &[u8], context: &[u8]) -> Result<Vec<u8>, Error>;
    fn decrypt(&self, key_ref: &str, envelope: &[u8], context: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error>;
    fn describe(&self, key_ref: &str) -> Result<KeyMetadata, Error>;
    fn revoke(&self, key_ref: &str) -> Result<(), Error>;
    fn lock(&self);
    fn unlock(&self);
}

struct StoredKey {
    bytes: Zeroizing<[u8; KEY_LEN]>,
    purpose: String,
    version: u32,
    revoked: bool,
}

struct ProviderState {
    keys: HashMap<String, StoredKey>,
    locked: bool,
}

/// Volatile provider intended for tests, demos, and short-lived embedded use.
/// It is NOT a production keystore: process termination loses keys and process
/// memory remains in the host's security boundary. A single mutex serializes
/// provider operations with lock/revoke so no new operation can pass a stale
/// lock-state check.
pub struct MemoryKeyProvider {
    state: Mutex<ProviderState>,
}

impl MemoryKeyProvider {
    pub fn new() -> Arc<Self> {
        Arc::new(Self { state: Mutex::new(ProviderState { keys: HashMap::new(), locked: false }) })
    }

    #[cfg(test)]
    pub(crate) fn provision_for_test(&self, key_ref: &str, purpose: &str, material: [u8; KEY_LEN]) {
        let mut state = self.state.lock().expect("test key mutex");
        state.keys.insert(key_ref.to_owned(), StoredKey { bytes: Zeroizing::new(material), purpose: purpose.to_owned(), version: 1, revoked: false });
    }

    fn from_snapshot(snapshot: &[u8]) -> Result<Arc<Self>, Error> {
        if snapshot.len() < 8 || &snapshot[..4] != b"JMK1" { return Err(Error::InvalidEnvelope); }
        let count = u32::from_be_bytes(snapshot[4..8].try_into().map_err(|_| Error::InvalidEnvelope)?) as usize;
        if count > 4096 { return Err(Error::TooLarge); }
        let mut offset = 8usize;
        let mut keys = HashMap::with_capacity(count);
        for _ in 0..count {
            let key_len = read_u16(snapshot, &mut offset)?;
            let purpose_len = read_u16(snapshot, &mut offset)?;
            let version = read_u32(snapshot, &mut offset)?;
            let revoked = read_u8(snapshot, &mut offset)? != 0;
            if key_len == 0 || key_len > MAX_KEY_REF || purpose_len == 0 || purpose_len > 128 || version == 0 {
                return Err(Error::InvalidEnvelope);
            }
            let key_ref = read_string(snapshot, &mut offset, key_len)?;
            let purpose = read_string(snapshot, &mut offset, purpose_len)?;
            let material = read_exact::<KEY_LEN>(snapshot, &mut offset)?;
            if keys.contains_key(&key_ref) { return Err(Error::InvalidEnvelope); }
            let mut bytes = Zeroizing::new(material);
            if revoked { bytes[..].fill(0); }
            keys.insert(key_ref, StoredKey { bytes, purpose, version, revoked });
        }
        if offset != snapshot.len() { return Err(Error::InvalidEnvelope); }
        Ok(Arc::new(Self { state: Mutex::new(ProviderState { keys, locked: false }) }))
    }

    fn export_snapshot(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let state = self.state.lock().map_err(|_| Error::CryptoFailure)?;
        if state.keys.len() > 4096 { return Err(Error::TooLarge); }
        let mut entries: Vec<_> = state.keys.iter().collect();
        entries.sort_by(|a, b| a.0.cmp(b.0));
        let mut out = Zeroizing::new(Vec::new());
        out.extend_from_slice(b"JMK1");
        out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        for (key_ref, item) in entries {
            if key_ref.len() > MAX_KEY_REF || item.purpose.len() > 128 { return Err(Error::InvalidEnvelope); }
            out.extend_from_slice(&(key_ref.len() as u16).to_be_bytes());
            out.extend_from_slice(&(item.purpose.len() as u16).to_be_bytes());
            out.extend_from_slice(&item.version.to_be_bytes());
            out.push(u8::from(item.revoked));
            out.extend_from_slice(key_ref.as_bytes());
            out.extend_from_slice(item.purpose.as_bytes());
            out.extend_from_slice(&item.bytes[..]);
        }
        Ok(out)
    }
}

impl KeyProvider for MemoryKeyProvider {
    fn create_key(&self, key_ref: &str, purpose: &str) -> Result<KeyMetadata, Error> {
        validate_key_ref(key_ref)?;
        validate_label(purpose)?;
        let mut material = Zeroizing::new([0u8; KEY_LEN]);
        getrandom(&mut material[..]).map_err(|_| Error::CryptoFailure)?;
        let mut state = self.state.lock().map_err(|_| Error::CryptoFailure)?;
        ensure_unlocked(&state)?;
        if state.keys.contains_key(key_ref) { return Err(Error::KeyAlreadyExists); }
        state.keys.insert(key_ref.to_owned(), StoredKey { bytes: material, purpose: purpose.to_owned(), version: 1, revoked: false });
        Ok(metadata(key_ref, state.keys.get(key_ref).ok_or(Error::KeyNotFound)?))
    }

    fn derive_key(&self, parent_ref: &str, derived_ref: &str, salt: &[u8], info: &[u8], purpose: &str) -> Result<KeyMetadata, Error> {
        validate_key_ref(parent_ref)?;
        validate_key_ref(derived_ref)?;
        validate_label(purpose)?;
        if salt.is_empty() || salt.len() > 1024 || info.is_empty() || info.len() > 4096 { return Err(Error::InvalidContext); }
        let mut state = self.state.lock().map_err(|_| Error::CryptoFailure)?;
        ensure_unlocked(&state)?;
        if state.keys.contains_key(derived_ref) { return Err(Error::KeyAlreadyExists); }
        let parent = state.keys.get(parent_ref).ok_or(Error::KeyNotFound)?;
        if parent.revoked { return Err(Error::KeyRevoked); }
        let parent_material = Zeroizing::new(*parent.bytes);
        let hk = Hkdf::<Sha256>::new(Some(salt), &parent_material[..]);
        let mut derived = Zeroizing::new([0u8; KEY_LEN]);
        hk.expand(info, &mut derived[..]).map_err(|_| Error::CryptoFailure)?;
        state.keys.insert(derived_ref.to_owned(), StoredKey { bytes: derived, purpose: purpose.to_owned(), version: 1, revoked: false });
        Ok(metadata(derived_ref, state.keys.get(derived_ref).ok_or(Error::KeyNotFound)?))
    }

    fn rotate_key(&self, old_ref: &str, new_ref: &str) -> Result<KeyMetadata, Error> {
        validate_key_ref(old_ref)?;
        validate_key_ref(new_ref)?;
        let mut material = Zeroizing::new([0u8; KEY_LEN]);
        getrandom(&mut material[..]).map_err(|_| Error::CryptoFailure)?;
        let mut state = self.state.lock().map_err(|_| Error::CryptoFailure)?;
        ensure_unlocked(&state)?;
        let old = state.keys.get(old_ref).ok_or(Error::KeyNotFound)?;
        if old.revoked { return Err(Error::KeyRevoked); }
        let purpose = old.purpose.clone();
        let version = old.version.checked_add(1).ok_or(Error::CryptoFailure)?;
        if state.keys.contains_key(new_ref) { return Err(Error::KeyAlreadyExists); }
        state.keys.insert(new_ref.to_owned(), StoredKey { bytes: material, purpose, version, revoked: false });
        Ok(metadata(new_ref, state.keys.get(new_ref).ok_or(Error::KeyNotFound)?))
    }

    fn wrap_key(&self, key_ref: &str, wrapping_key_ref: &str, context: &[u8]) -> Result<Vec<u8>, Error> {
        validate_context(context)?;
        let state = self.state.lock().map_err(|_| Error::CryptoFailure)?;
        ensure_unlocked(&state)?;
        let target = state.keys.get(key_ref).ok_or(Error::KeyNotFound)?;
        let wrapping = state.keys.get(wrapping_key_ref).ok_or(Error::KeyNotFound)?;
        if target.revoked || wrapping.revoked { return Err(Error::KeyRevoked); }
        if wrapping.purpose != "key-wrapping" { return Err(Error::InvalidContext); }
        let target_material = Zeroizing::new(*target.bytes);
        let wrapping_material = Zeroizing::new(*wrapping.bytes);
        let wrap_context = make_wrap_context_v2(key_ref, &target.purpose, context)?;
        let encrypted = encrypt_raw(&wrapping_material, &target_material[..], &wrap_context)?;
        let mut out = Vec::with_capacity(8 + key_ref.len() + target.purpose.len() + encrypted.len());
        out.extend_from_slice(WRAP_MAGIC);
        out.extend_from_slice(&(key_ref.len() as u16).to_be_bytes());
        out.extend_from_slice(&(target.purpose.len() as u16).to_be_bytes());
        out.extend_from_slice(key_ref.as_bytes());
        out.extend_from_slice(target.purpose.as_bytes());
        out.extend_from_slice(&encrypted);
        Ok(out)
    }

    fn import_wrapped_key(&self, wrapping_key_ref: &str, new_key_ref: &str, envelope: &[u8], context: &[u8], purpose: &str) -> Result<KeyMetadata, Error> {
        validate_key_ref(new_key_ref)?;
        validate_label(purpose)?;
        validate_context(context)?;
        let mut state = self.state.lock().map_err(|_| Error::CryptoFailure)?;
        ensure_unlocked(&state)?;
        if state.keys.contains_key(new_key_ref) { return Err(Error::KeyAlreadyExists); }
        let wrapping = state.keys.get(wrapping_key_ref).ok_or(Error::KeyNotFound)?;
        if wrapping.revoked { return Err(Error::KeyRevoked); }
        let wrapping_material = Zeroizing::new(*wrapping.bytes);
        let plaintext = if envelope.len() >= 8 && &envelope[..4] == WRAP_MAGIC {
            if wrapping.purpose != "key-wrapping" { return Err(Error::InvalidContext); }
            let source_len = u16::from_be_bytes(envelope[4..6].try_into().map_err(|_| Error::InvalidEnvelope)?) as usize;
            let source_purpose_len = u16::from_be_bytes(envelope[6..8].try_into().map_err(|_| Error::InvalidEnvelope)?) as usize;
            let metadata_end = 8usize.checked_add(source_len).and_then(|v| v.checked_add(source_purpose_len)).ok_or(Error::InvalidEnvelope)?;
            if source_len == 0 || source_len > MAX_KEY_REF || source_purpose_len == 0 || source_purpose_len > 128 || envelope.len() <= metadata_end { return Err(Error::InvalidEnvelope); }
            let source_ref = std::str::from_utf8(&envelope[8..8 + source_len]).map_err(|_| Error::InvalidEnvelope)?;
            let source_purpose = std::str::from_utf8(&envelope[8 + source_len..metadata_end]).map_err(|_| Error::InvalidEnvelope)?;
            validate_key_ref(source_ref)?;
            validate_label(source_purpose)?;
            if source_purpose != purpose { return Err(Error::InvalidContext); }
            let wrap_context = make_wrap_context_v2(source_ref, source_purpose, context)?;
            decrypt_raw(&wrapping_material, &envelope[metadata_end..], &wrap_context)?
        } else if envelope.len() >= 4 && &envelope[..4] == LEGACY_ENVELOPE_MAGIC {
            // v0.6 wrapped keys used a bare JYK1 envelope and bound the original
            // key reference supplied as `new_key_ref` plus the recovery context.
            let legacy_context = make_wrap_context_v1(new_key_ref, context)?;
            decrypt_raw(&wrapping_material, envelope, &legacy_context)?
        } else {
            return Err(Error::InvalidEnvelope);
        };
        if plaintext.len() != KEY_LEN { return Err(Error::InvalidEnvelope); }
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        key.copy_from_slice(&plaintext);
        state.keys.insert(new_key_ref.to_owned(), StoredKey { bytes: key, purpose: purpose.to_owned(), version: 1, revoked: false });
        Ok(metadata(new_key_ref, state.keys.get(new_key_ref).ok_or(Error::KeyNotFound)?))
    }

    fn encrypt(&self, key_ref: &str, plaintext: &[u8], context: &[u8]) -> Result<Vec<u8>, Error> {
        if plaintext.len() > MAX_PAYLOAD { return Err(Error::TooLarge); }
        validate_context(context)?;
        let state = self.state.lock().map_err(|_| Error::CryptoFailure)?;
        ensure_unlocked(&state)?;
        let item = state.keys.get(key_ref).ok_or(Error::KeyNotFound)?;
        if item.revoked { return Err(Error::KeyRevoked); }
        let key = Zeroizing::new(*item.bytes);
        let aad = make_aad_v2(key_ref, &item.purpose, context)?;
        encrypt_raw(&key, plaintext, &aad)
    }

    fn decrypt(&self, key_ref: &str, envelope: &[u8], context: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        if envelope.len() > MAX_PAYLOAD + 4 + NONCE_LEN + TAG_LEN { return Err(Error::TooLarge); }
        validate_context(context)?;
        let state = self.state.lock().map_err(|_| Error::CryptoFailure)?;
        ensure_unlocked(&state)?;
        let item = state.keys.get(key_ref).ok_or(Error::KeyNotFound)?;
        if item.revoked { return Err(Error::KeyRevoked); }
        let key = Zeroizing::new(*item.bytes);
        let aad = if envelope.len() >= 4 && &envelope[..4] == LEGACY_ENVELOPE_MAGIC {
            make_aad(key_ref, context)?
        } else {
            make_aad_v2(key_ref, &item.purpose, context)?
        };
        decrypt_raw(&key, envelope, &aad)
    }

    fn describe(&self, key_ref: &str) -> Result<KeyMetadata, Error> {
        validate_key_ref(key_ref)?;
        let state = self.state.lock().map_err(|_| Error::CryptoFailure)?;
        ensure_unlocked(&state)?;
        let item = state.keys.get(key_ref).ok_or(Error::KeyNotFound)?;
        Ok(metadata(key_ref, item))
    }

    fn revoke(&self, key_ref: &str) -> Result<(), Error> {
        validate_key_ref(key_ref)?;
        let mut state = self.state.lock().map_err(|_| Error::CryptoFailure)?;
        ensure_unlocked(&state)?;
        let item = state.keys.get_mut(key_ref).ok_or(Error::KeyNotFound)?;
        item.bytes[..].fill(0);
        item.revoked = true;
        Ok(())
    }

    fn lock(&self) { if let Ok(mut state) = self.state.lock() { state.locked = true; } }
    fn unlock(&self) { if let Ok(mut state) = self.state.lock() { state.locked = false; } }
}

/// Supplies a 256-bit wrapping key from a platform keystore. Implementations
/// should use an OS-protected key entry or a hardware-backed key operation.
/// Returning key bytes means the key is available to this process; adapters
/// requiring non-exportable TPM/HSM keys should implement `KeyProvider` directly.
pub trait NativeMasterKeySource: Send + Sync {
    fn get_or_create_master_key(&self, namespace: &str) -> Result<Zeroizing<[u8; 32]>, Error>;
}

/// Encrypted, file-backed key provider. The 256-bit master key MUST be supplied
/// by an external OS keystore/TPM/HSM integration; this type never writes it to
/// disk. It is a portable persistence adapter, not a substitute for hardware
/// key custody. The store is decrypted only for the duration of an operation.
pub struct EncryptedFileKeyProvider {
    path: std::path::PathBuf,
    master_key: Zeroizing<[u8; 32]>,
    store_id: Vec<u8>,
    gate: Mutex<bool>,
    lock_timeout: Duration,
}

impl EncryptedFileKeyProvider {
    pub fn open_with_master_key_source(
        path: impl Into<std::path::PathBuf>,
        source: &dyn NativeMasterKeySource,
        namespace: &str,
        store_id: &[u8],
    ) -> Result<Arc<Self>, Error> {
        if namespace.is_empty() || namespace.len() > 256 || namespace.contains('\0') { return Err(Error::InvalidContext); }
        let master = source.get_or_create_master_key(namespace)?;
        Self::open(path, master, store_id)
    }

    pub fn open(path: impl Into<std::path::PathBuf>, master_key: Zeroizing<[u8; 32]>, store_id: &[u8]) -> Result<Arc<Self>, Error> {
        if store_id.is_empty() || store_id.len() > 256 || store_id.contains(&0) { return Err(Error::InvalidContext); }
        let provider = Arc::new(Self { path: path.into(), master_key, store_id: store_id.to_vec(), gate: Mutex::new(false), lock_timeout: Duration::from_secs(5) });
        if let Ok(metadata) = std::fs::symlink_metadata(&provider.path) {
            if metadata.file_type().is_symlink() || !metadata.is_file() { return Err(Error::StorageFailure); }
        }
        // Serialize initialization as well: two processes opening a new store at
        // the same time must not race to create competing initial catalogues.
        let _process_lock = provider.acquire_process_lock()?;
        if !provider.path.exists() {
            let empty = MemoryKeyProvider::new();
            provider.persist(&empty.export_snapshot()?)?;
        } else {
            let _ = provider.load()?;
        }
        Ok(provider)
    }

    fn aad(&self) -> Vec<u8> {
        let mut aad = b"JULYSES/NATIVE-KEYSTORE/1|".to_vec();
        aad.extend_from_slice(self.store_id.as_slice());
        aad
    }

    fn load(&self) -> Result<Arc<MemoryKeyProvider>, Error> {
        use std::io::Read;
        let path_metadata = std::fs::symlink_metadata(&self.path).map_err(|_| Error::StorageFailure)?;
        if path_metadata.file_type().is_symlink() || !path_metadata.is_file() { return Err(Error::StorageFailure); }
        let file = open_regular_file_no_follow(&self.path)?;
        let metadata = file.metadata().map_err(|_| Error::StorageFailure)?;
        if metadata.len() > 8 * 1024 * 1024 || metadata.len() < 4 + NONCE_LEN + TAG_LEN { return Err(Error::InvalidEnvelope); }
        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        file.take(8 * 1024 * 1024 + 1).read_to_end(&mut bytes).map_err(|_| Error::StorageFailure)?;
        if bytes.len() > 8 * 1024 * 1024 { return Err(Error::TooLarge); }
        if bytes.len() < 4 + NONCE_LEN + TAG_LEN || &bytes[..4] != b"JKS1" { return Err(Error::InvalidEnvelope); }
        let cipher = Aes256Gcm::new_from_slice(&self.master_key[..]).map_err(|_| Error::CryptoFailure)?;
        let plaintext = Zeroizing::new(cipher.decrypt(Nonce::from_slice(&bytes[4..16]), Payload { msg: &bytes[16..], aad: &self.aad() })
            .map_err(|_| Error::AuthenticationFailed)?);
        MemoryKeyProvider::from_snapshot(&plaintext)
    }

    fn persist(&self, snapshot: &[u8]) -> Result<(), Error> {
        use std::io::Write;
        let mut nonce = [0u8; NONCE_LEN];
        getrandom(&mut nonce).map_err(|_| Error::CryptoFailure)?;
        let cipher = Aes256Gcm::new_from_slice(&self.master_key[..]).map_err(|_| Error::CryptoFailure)?;
        let ciphertext = cipher.encrypt(Nonce::from_slice(&nonce), Payload { msg: snapshot, aad: &self.aad() }).map_err(|_| Error::CryptoFailure)?;
        let mut output = Vec::with_capacity(4 + NONCE_LEN + ciphertext.len());
        output.extend_from_slice(b"JKS1");
        output.extend_from_slice(&nonce);
        output.extend_from_slice(&ciphertext);

        let parent = self.path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| std::path::Path::new("."));
        std::fs::create_dir_all(parent).map_err(|_| Error::StorageFailure)?;
        if let Ok(metadata) = std::fs::symlink_metadata(&self.path) {
            if metadata.file_type().is_symlink() || !metadata.is_file() { return Err(Error::StorageFailure); }
        }
        let mut random = [0u8; 8];
        getrandom(&mut random).map_err(|_| Error::CryptoFailure)?;
        let suffix = random.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let temp = self.path.with_extension(format!("julyses-{suffix}.tmp"));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let write_result = (|| -> Result<(), Error> {
            let mut file = options.open(&temp).map_err(|_| Error::StorageFailure)?;
            file.write_all(&output).map_err(|_| Error::StorageFailure)?;
            file.sync_all().map_err(|_| Error::StorageFailure)?;
            atomic_replace(&temp, &self.path)?;
            if let Ok(dir) = std::fs::File::open(parent) { let _ = dir.sync_all(); }
            Ok(())
        })();
        if write_result.is_err() { let _ = std::fs::remove_file(&temp); }
        write_result
    }

    fn lock_path(&self) -> std::path::PathBuf {
        let mut name = self.path.as_os_str().to_os_string();
        name.push(".lock");
        std::path::PathBuf::from(name)
    }

    fn acquire_process_lock(&self) -> Result<ProcessLock, Error> {
        let lock_path = self.lock_path();
        let parent = lock_path.parent().filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        std::fs::create_dir_all(parent).map_err(|_| Error::StorageFailure)?;
        if let Ok(metadata) = std::fs::symlink_metadata(&lock_path) {
            if metadata.file_type().is_symlink() || !metadata.is_file() { return Err(Error::StorageFailure); }
        }
        let file = open_lock_file_no_follow(&lock_path)?;
        let start = Instant::now();
        loop {
            match FileExt::try_lock_exclusive(&file) {
                Ok(()) => return Ok(ProcessLock(file)),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    if start.elapsed() >= self.lock_timeout { return Err(Error::StorageBusy); }
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(_) => return Err(Error::StorageFailure),
            }
        }
    }

    fn with_provider<T>(&self, persist: bool, operation: impl FnOnce(&MemoryKeyProvider) -> Result<T, Error>) -> Result<T, Error> {
        // The in-process mutex serializes lock/unlock with operations. The OS file
        // lock additionally serializes independent JULYSES processes using this store.
        let locked = self.gate.lock().map_err(|_| Error::CryptoFailure)?;
        if *locked { return Err(Error::ProviderLocked); }
        let _process_lock = self.acquire_process_lock()?;
        let provider = self.load()?;
        let result = operation(&provider)?;
        if persist { let snapshot = provider.export_snapshot()?; self.persist(&snapshot)?; }
        Ok(result)
    }
}


/// Open a regular catalogue without following a final-component symlink.
/// The parent directory must still be private to the application account.
fn open_regular_file_no_follow(path: &std::path::Path) -> Result<std::fs::File, Error> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    configure_no_follow(&mut options);
    let file = options.open(path).map_err(|_| Error::StorageFailure)?;
    ensure_regular_non_reparse(&file)?;
    Ok(file)
}

/// Open/create the advisory lock without following a final-component symlink.
fn open_lock_file_no_follow(path: &std::path::Path) -> Result<std::fs::File, Error> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    configure_no_follow(&mut options);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path).map_err(|_| Error::StorageFailure)?;
    ensure_regular_non_reparse(&file)?;
    Ok(file)
}

#[cfg(unix)]
fn configure_no_follow(options: &mut std::fs::OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
}

#[cfg(windows)]
fn configure_no_follow(options: &mut std::fs::OpenOptions) {
    use std::os::windows::fs::OpenOptionsExt;
    // FILE_FLAG_OPEN_REPARSE_POINT: open the reparse point itself so it can be rejected.
    options.custom_flags(0x0020_0000);
}

#[cfg(not(any(unix, windows)))]
fn configure_no_follow(_options: &mut std::fs::OpenOptions) {}

fn ensure_regular_non_reparse(file: &std::fs::File) -> Result<(), Error> {
    let metadata = file.metadata().map_err(|_| Error::StorageFailure)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(Error::StorageFailure);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(Error::StorageFailure);
        }
    }
    Ok(())
}

struct ProcessLock(std::fs::File);
impl Drop for ProcessLock {
    fn drop(&mut self) { let _ = FileExt::unlock(&self.0); }
}

impl KeyProvider for EncryptedFileKeyProvider {
    fn create_key(&self, r: &str, p: &str) -> Result<KeyMetadata, Error> { self.with_provider(true, |k| k.create_key(r, p)) }
    fn derive_key(&self, p: &str, r: &str, s: &[u8], i: &[u8], purpose: &str) -> Result<KeyMetadata, Error> { self.with_provider(true, |k| k.derive_key(p, r, s, i, purpose)) }
    fn rotate_key(&self, old: &str, new: &str) -> Result<KeyMetadata, Error> { self.with_provider(true, |k| k.rotate_key(old, new)) }
    fn wrap_key(&self, r: &str, w: &str, c: &[u8]) -> Result<Vec<u8>, Error> { self.with_provider(false, |k| k.wrap_key(r, w, c)) }
    fn import_wrapped_key(&self, w: &str, r: &str, e: &[u8], c: &[u8], p: &str) -> Result<KeyMetadata, Error> { self.with_provider(true, |k| k.import_wrapped_key(w, r, e, c, p)) }
    fn encrypt(&self, r: &str, p: &[u8], c: &[u8]) -> Result<Vec<u8>, Error> { self.with_provider(false, |k| k.encrypt(r, p, c)) }
    fn decrypt(&self, r: &str, e: &[u8], c: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> { self.with_provider(false, |k| k.decrypt(r, e, c)) }
    fn describe(&self, r: &str) -> Result<KeyMetadata, Error> { self.with_provider(false, |k| k.describe(r)) }
    fn revoke(&self, r: &str) -> Result<(), Error> { self.with_provider(true, |k| k.revoke(r)) }
    fn lock(&self) { if let Ok(mut locked) = self.gate.lock() { *locked = true; } }
    fn unlock(&self) { if let Ok(mut locked) = self.gate.lock() { *locked = false; } }
}

#[cfg(not(windows))]
fn atomic_replace(source: &std::path::Path, destination: &std::path::Path) -> Result<(), Error> {
    std::fs::rename(source, destination).map_err(|_| Error::StorageFailure)
}

#[cfg(windows)]
fn atomic_replace(source: &std::path::Path, destination: &std::path::Path) -> Result<(), Error> {
    use std::os::windows::ffi::OsStrExt;
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;
    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(existing: *const u16, new_name: *const u16, flags: u32) -> i32;
    }
    let from: Vec<u16> = source.as_os_str().encode_wide().chain(Some(0)).collect();
    let to: Vec<u16> = destination.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: both paths are valid, NUL-terminated UTF-16 buffers for this call.
    let result = unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) };
    if result == 0 { Err(Error::StorageFailure) } else { Ok(()) }
}

fn read_u8(input: &[u8], offset: &mut usize) -> Result<u8, Error> {
    let value = *input.get(*offset).ok_or(Error::InvalidEnvelope)?; *offset += 1; Ok(value)
}
fn read_u16(input: &[u8], offset: &mut usize) -> Result<usize, Error> {
    let end = (*offset).checked_add(2).ok_or(Error::InvalidEnvelope)?;
    let value = u16::from_be_bytes(input.get(*offset..end).ok_or(Error::InvalidEnvelope)?.try_into().map_err(|_| Error::InvalidEnvelope)?) as usize;
    *offset = end; Ok(value)
}
fn read_u32(input: &[u8], offset: &mut usize) -> Result<u32, Error> {
    let end = (*offset).checked_add(4).ok_or(Error::InvalidEnvelope)?;
    let value = u32::from_be_bytes(input.get(*offset..end).ok_or(Error::InvalidEnvelope)?.try_into().map_err(|_| Error::InvalidEnvelope)?);
    *offset = end; Ok(value)
}
fn read_string(input: &[u8], offset: &mut usize, len: usize) -> Result<String, Error> {
    let end = (*offset).checked_add(len).ok_or(Error::InvalidEnvelope)?;
    let value = std::str::from_utf8(input.get(*offset..end).ok_or(Error::InvalidEnvelope)?).map_err(|_| Error::InvalidEnvelope)?.to_owned();
    *offset = end; Ok(value)
}
fn read_exact<const N: usize>(input: &[u8], offset: &mut usize) -> Result<[u8; N], Error> {
    let end = (*offset).checked_add(N).ok_or(Error::InvalidEnvelope)?;
    let value = input.get(*offset..end).ok_or(Error::InvalidEnvelope)?.try_into().map_err(|_| Error::InvalidEnvelope)?;
    *offset = end; Ok(value)
}

fn ensure_unlocked(state: &ProviderState) -> Result<(), Error> {
    if state.locked { Err(Error::ProviderLocked) } else { Ok(()) }
}
fn metadata(key_ref: &str, item: &StoredKey) -> KeyMetadata {
    KeyMetadata { key_ref: key_ref.to_owned(), algorithm: "AES-256-GCM", purpose: item.purpose.clone(), version: item.version, exportable: false, revoked: item.revoked }
}
fn encrypt_raw(key: &[u8; KEY_LEN], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
    if plaintext.len() > MAX_PAYLOAD { return Err(Error::TooLarge); }
    let mut nonce = [0u8; NONCE_LEN];
    getrandom(&mut nonce).map_err(|_| Error::CryptoFailure)?;
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| Error::CryptoFailure)?;
    let ciphertext = cipher.encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad }).map_err(|_| Error::CryptoFailure)?;
    let mut out = Vec::with_capacity(ENVELOPE_MAGIC.len() + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(ENVELOPE_MAGIC);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}
fn decrypt_raw(key: &[u8; KEY_LEN], envelope: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if envelope.len() > MAX_PAYLOAD + 4 + NONCE_LEN + TAG_LEN { return Err(Error::TooLarge); }
    if envelope.len() < 4 + NONCE_LEN + TAG_LEN || (&envelope[..4] != ENVELOPE_MAGIC && &envelope[..4] != LEGACY_ENVELOPE_MAGIC) { return Err(Error::InvalidEnvelope); }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| Error::CryptoFailure)?;
    let plaintext = cipher.decrypt(Nonce::from_slice(&envelope[4..16]), Payload { msg: &envelope[16..], aad }).map_err(|_| Error::AuthenticationFailed)?;
    Ok(Zeroizing::new(plaintext))
}
fn validate_key_ref(value: &str) -> Result<(), Error> {
    if value.is_empty() || value.len() > MAX_KEY_REF || value.contains('\0') { Err(Error::InvalidKeyRef) } else { Ok(()) }
}
fn validate_label(value: &str) -> Result<(), Error> {
    if value.is_empty() || value.len() > 128 || value.contains('\0') { Err(Error::InvalidContext) } else { Ok(()) }
}
fn validate_context(value: &[u8]) -> Result<(), Error> {
    if value.is_empty() || value.len() > MAX_CONTEXT || value.contains(&0) { Err(Error::InvalidContext) } else { Ok(()) }
}
fn make_aad(key_ref: &str, context: &[u8]) -> Result<Vec<u8>, Error> {
    validate_key_ref(key_ref)?;
    validate_context(context)?;
    let mut aad = Vec::with_capacity(16 + key_ref.len() + context.len());
    aad.extend_from_slice(b"JULYSES/KEY/1");
    aad.extend_from_slice(&(key_ref.len() as u16).to_be_bytes());
    aad.extend_from_slice(key_ref.as_bytes());
    aad.extend_from_slice(context);
    Ok(aad)
}
fn make_aad_v2(key_ref: &str, purpose: &str, context: &[u8]) -> Result<Vec<u8>, Error> {
    validate_key_ref(key_ref)?;
    validate_label(purpose)?;
    validate_context(context)?;
    let mut aad = b"JULYSES/KEY/2".to_vec();
    aad.extend_from_slice(&(key_ref.len() as u16).to_be_bytes());
    aad.extend_from_slice(key_ref.as_bytes());
    aad.extend_from_slice(&(purpose.len() as u16).to_be_bytes());
    aad.extend_from_slice(purpose.as_bytes());
    aad.extend_from_slice(&(context.len() as u32).to_be_bytes());
    aad.extend_from_slice(context);
    Ok(aad)
}
fn make_wrap_context_v1(key_ref: &str, context: &[u8]) -> Result<Vec<u8>, Error> {
    validate_key_ref(key_ref)?;
    validate_context(context)?;
    let mut output = b"JULYSES/KEYWRAP/1|".to_vec();
    output.extend_from_slice(key_ref.as_bytes());
    output.push(b'|');
    output.extend_from_slice(context);
    Ok(output)
}
fn make_wrap_context_v2(key_ref: &str, purpose: &str, context: &[u8]) -> Result<Vec<u8>, Error> {
    validate_key_ref(key_ref)?;
    validate_label(purpose)?;
    validate_context(context)?;
    let mut output = b"JULYSES/KEYWRAP/2".to_vec();
    output.extend_from_slice(&(key_ref.len() as u16).to_be_bytes());
    output.extend_from_slice(key_ref.as_bytes());
    output.extend_from_slice(&(purpose.len() as u16).to_be_bytes());
    output.extend_from_slice(purpose.as_bytes());
    output.extend_from_slice(&(context.len() as u32).to_be_bytes());
    output.extend_from_slice(context);
    Ok(output)
}


#[cfg(test)]
mod compatibility_tests {
    use super::*;

    #[test]
    fn decrypts_legacy_jyk1_key_envelopes() {
        let key = [0x5cu8; KEY_LEN];
        let context = b"legacy/app/record";
        let key_ref = "legacy/data";
        let aad = make_aad(key_ref, context).unwrap();
        let mut nonce = [0u8; NONCE_LEN];
        getrandom(&mut nonce).unwrap();
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let ciphertext = cipher.encrypt(Nonce::from_slice(&nonce), Payload { msg: b"legacy payload", aad: &aad }).unwrap();
        let mut envelope = b"JYK1".to_vec();
        envelope.extend_from_slice(&nonce);
        envelope.extend_from_slice(&ciphertext);
        let provider = MemoryKeyProvider::new();
        provider.provision_for_test(key_ref, "legacy-purpose", key);
        assert_eq!(&*provider.decrypt(key_ref, &envelope, context).unwrap(), b"legacy payload");
    }

    #[test]
    fn imports_legacy_v06_wrapped_key_envelope() {
        let wrapping_key = [0x61u8; KEY_LEN];
        let data_key = [0x72u8; KEY_LEN];
        let context = b"backup/recovery/v1";
        let key_ref = "backup/data-key";
        let wrap_aad = make_wrap_context_v1(key_ref, context).unwrap();
        let mut nonce = [0u8; NONCE_LEN];
        getrandom(&mut nonce).unwrap();
        let cipher = Aes256Gcm::new_from_slice(&wrapping_key).unwrap();
        let ciphertext = cipher.encrypt(Nonce::from_slice(&nonce), Payload { msg: &data_key, aad: &wrap_aad }).unwrap();
        let mut legacy_envelope = b"JYK1".to_vec();
        legacy_envelope.extend_from_slice(&nonce);
        legacy_envelope.extend_from_slice(&ciphertext);

        let provider = MemoryKeyProvider::new();
        provider.provision_for_test("wrapping", "key-wrapping", wrapping_key);
        provider.import_wrapped_key("wrapping", key_ref, &legacy_envelope, context, "backup-encryption").unwrap();
        let encrypted = provider.encrypt(key_ref, b"restored", b"record/1").unwrap();
        assert_eq!(&*provider.decrypt(key_ref, &encrypted, b"record/1").unwrap(), b"restored");
    }


    #[test]
    fn memory_provider_revoke_is_denied_while_locked() {
        let provider = MemoryKeyProvider::new();
        provider.create_key("locked/key", "data-encryption").unwrap();
        provider.lock();
        assert!(matches!(provider.revoke("locked/key"), Err(Error::ProviderLocked)));
        provider.unlock();
        provider.revoke("locked/key").unwrap();
        assert!(matches!(provider.describe("locked/key"), Err(Error::KeyRevoked)));
    }

    #[test]
    fn encrypted_file_provider_serializes_multiple_instances() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(2000);
        let name = format!("julyses-multiprocess-store-{}-{}.jks", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let path = std::env::temp_dir().join(name);
        let master = [0x44u8; 32];
        let first = EncryptedFileKeyProvider::open(&path, Zeroizing::new(master), b"multi-store").unwrap();
        let second = EncryptedFileKeyProvider::open(&path, Zeroizing::new(master), b"multi-store").unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
        let first_thread = {
            let provider = Arc::clone(&first);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                for index in 0..8 {
                    provider.create_key(&format!("first/key-{index}"), "data-encryption").unwrap();
                }
            })
        };
        let second_thread = {
            let provider = Arc::clone(&second);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                for index in 0..8 {
                    provider.create_key(&format!("second/key-{index}"), "data-encryption").unwrap();
                }
            })
        };
        barrier.wait();
        first_thread.join().unwrap();
        second_thread.join().unwrap();
        for index in 0..8 {
            assert!(first.describe(&format!("first/key-{index}")).is_ok());
            assert!(first.describe(&format!("second/key-{index}")).is_ok());
        }
        let _ = std::fs::remove_file(&path);
        let mut lock_path = path.as_os_str().to_os_string(); lock_path.push(".lock");
        let _ = std::fs::remove_file(std::path::PathBuf::from(lock_path));
    }

    #[cfg(unix)]
    #[test]
    fn encrypted_file_provider_rejects_symlink_lock_file() {
        use std::os::unix::fs::symlink;
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(4000);
        let suffix = format!("{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let base = std::env::temp_dir();
        let store = base.join(format!("julyses-lock-store-{suffix}.jks"));
        let target = base.join(format!("julyses-lock-target-{suffix}"));
        std::fs::write(&target, b"do-not-touch").unwrap();
        let mut lock_name = store.as_os_str().to_os_string();
        lock_name.push(".lock");
        let lock_path = std::path::PathBuf::from(lock_name);
        symlink(&target, &lock_path).unwrap();
        let result = EncryptedFileKeyProvider::open(&store, Zeroizing::new([0x56u8; 32]), b"symlink-lock");
        assert!(matches!(result, Err(Error::StorageFailure)));
        assert_eq!(std::fs::read(&target).unwrap(), b"do-not-touch");
        let _ = std::fs::remove_file(&lock_path);
        let _ = std::fs::remove_file(&target);
        let _ = std::fs::remove_file(&store);
    }

    #[cfg(unix)]
    #[test]
    fn encrypted_file_provider_rejects_symlink_target() {
        use std::os::unix::fs::symlink;
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(3000);
        let base = std::env::temp_dir();
        let suffix = format!("{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let target = base.join(format!("julyses-real-{suffix}.jks"));
        let link = base.join(format!("julyses-link-{suffix}.jks"));
        std::fs::write(&target, b"do-not-touch").unwrap();
        symlink(&target, &link).unwrap();
        let result = EncryptedFileKeyProvider::open(&link, Zeroizing::new([0x55u8; 32]), b"symlink-store");
        assert!(matches!(result, Err(Error::StorageFailure)));
        assert_eq!(std::fs::read(&target).unwrap(), b"do-not-touch");
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&target);
    }
}
