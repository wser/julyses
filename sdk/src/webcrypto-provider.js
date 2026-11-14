/**
 * JULYSES Web Crypto provider.
 * Uses the platform Web Crypto implementation (AES-256-GCM, HKDF-SHA-256).
 * It is a concrete provider, not a substitute for platform key custody or a security audit.
 * Raw key material is imported as non-extractable CryptoKeys. JavaScript cannot promise
 * physical zeroization of engine-managed CryptoKey material.
 */

const MAGIC = new TextEncoder().encode('JULYSES1'); // 8 bytes; provider envelope v1
const NONCE_BYTES = 12;
const TAG_BITS = 128;
const MAX_CONTEXT_BYTES = 4096;
const MAX_ENVELOPE_BYTES = 1024 * 1024 * 1024;
const encoder = new TextEncoder();

export class JULYSESError extends Error {
  constructor(code, message = code) { super(message); this.name = 'JULYSESError'; this.code = code; }
}

function asBytes(value) {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  throw new JULYSESError('INVALID_BYTES');
}

function join(...parts) {
  const output = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) { output.set(part, offset); offset += part.length; }
  return output;
}

function validateContext(context) {
  if (typeof context !== 'string' || context.length === 0) throw new JULYSESError('INVALID_CONTEXT');
  const encoded = encoder.encode(context);
  if (encoded.length > MAX_CONTEXT_BYTES || encoded.includes(0)) throw new JULYSESError('INVALID_CONTEXT');
  return encoded;
}

function validateKey(secret) {
  const key = asBytes(secret);
  if (key.length !== 32) throw new JULYSESError('INVALID_KEY_LENGTH', 'JULYSES AES-256-GCM requires exactly 32 key bytes');
  return key;
}

function makeNonce(prefix, sequence) {
  if (!Number.isSafeInteger(sequence) || sequence < 0) throw new JULYSESError('INVALID_STREAM_SEQUENCE');
  const nonce = new Uint8Array(NONCE_BYTES);
  nonce.set(prefix, 0);
  new DataView(nonce.buffer).setBigUint64(4, BigInt(sequence), false);
  return nonce;
}

export function createWebCryptoProvider({ cryptoImpl = globalThis.crypto } = {}) {
  const subtle = cryptoImpl?.subtle;
  if (!subtle || typeof cryptoImpl.getRandomValues !== 'function') {
    throw new JULYSESError('WEBCRYPTO_UNAVAILABLE', 'A Web Crypto implementation is required');
  }

  async function importAes(secret) {
    const keyBytes = validateKey(secret);
    return subtle.importKey('raw', keyBytes, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }

  function validateHandle(keyHandle) {
    const aesKey = keyHandle?.aesKey;
    const hkdfKey = keyHandle?.hkdfKey;
    if (!aesKey || aesKey.type !== 'secret' || aesKey.algorithm?.name !== 'AES-GCM' ||
        !hkdfKey || hkdfKey.type !== 'secret' || hkdfKey.algorithm?.name !== 'HKDF') {
      throw new JULYSESError('INVALID_KEY_HANDLE');
    }
    return { aesKey, hkdfKey };
  }

  async function encryptUsingKey({ data, key, context }) {
    const plain = asBytes(data);
    const aadContext = validateContext(context);
    const nonce = cryptoImpl.getRandomValues(new Uint8Array(NONCE_BYTES));
    const aad = join(MAGIC, aadContext);
    const encrypted = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: TAG_BITS }, key, plain));
    return join(MAGIC, nonce, encrypted);
  }

  async function decryptUsingKey({ envelope, key, context }) {
    const input = asBytes(envelope);
    const aadContext = validateContext(context);
    if (input.length < MAGIC.length + NONCE_BYTES + TAG_BITS / 8 || input.length > MAX_ENVELOPE_BYTES) throw new JULYSESError('INVALID_ENVELOPE');
    for (let i = 0; i < MAGIC.length; i++) if (input[i] !== MAGIC[i]) throw new JULYSESError('INVALID_ENVELOPE');
    const nonce = input.subarray(MAGIC.length, MAGIC.length + NONCE_BYTES);
    const ciphertext = input.subarray(MAGIC.length + NONCE_BYTES);
    try {
      return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData: join(MAGIC, aadContext), tagLength: TAG_BITS }, key, ciphertext));
    } catch { throw new JULYSESError('AUTHENTICATION_FAILED'); }
  }

  async function encrypt({ data, secret, context }) {
    return encryptUsingKey({ data, key: await importAes(secret), context });
  }

  async function decrypt({ envelope, secret, context }) {
    return decryptUsingKey({ envelope, key: await importAes(secret), context });
  }

  async function encryptWithKey({ data, keyHandle, context }) {
    const { aesKey } = validateHandle(keyHandle);
    return encryptUsingKey({ data, key: aesKey, context });
  }

  async function decryptWithKey({ envelope, keyHandle, context }) {
    const { aesKey } = validateHandle(keyHandle);
    return decryptUsingKey({ envelope, key: aesKey, context });
  }

  async function createStreamWithHkdfKey(hkdfKey, { streamId, contextPrefix }) {
    const id = asBytes(streamId);
    if (id.length !== 16) throw new JULYSESError('INVALID_STREAM_ID');
    const prefix = validateContext(contextPrefix);
    const info = join(encoder.encode('JULYSES/STREAM/1'), prefix);
    const material = new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: id, info }, hkdfKey, 288));
    const aesKey = await subtle.importKey('raw', material.subarray(0, 32), { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    const noncePrefix = material.slice(32, 36);
    material.fill(0);
    let nextEncrypt = 0, nextDecrypt = 0, closed = false;
    const ensureOpen = () => { if (closed) throw new JULYSESError('STREAM_CLOSED'); };
    return Object.freeze({
      async encrypt({ data, sequence, context }) {
        ensureOpen();
        if (sequence !== nextEncrypt || sequence >= Number.MAX_SAFE_INTEGER) throw new JULYSESError('INVALID_STREAM_SEQUENCE');
        const nonce = makeNonce(noncePrefix, sequence), aad = validateContext(context);
        const encrypted = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: TAG_BITS }, aesKey, asBytes(data)));
        nextEncrypt++; return encrypted;
      },
      async decrypt({ envelope, sequence, context }) {
        ensureOpen();
        if (sequence !== nextDecrypt || sequence >= Number.MAX_SAFE_INTEGER) throw new JULYSESError('INVALID_STREAM_SEQUENCE');
        const nonce = makeNonce(noncePrefix, sequence), aad = validateContext(context);
        try {
          const plain = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: TAG_BITS }, aesKey, asBytes(envelope)));
          nextDecrypt++; return plain;
        } catch (error) { if (error instanceof JULYSESError) throw error; throw new JULYSESError('AUTHENTICATION_FAILED'); }
      },
      close() { closed = true; noncePrefix.fill(0); nextEncrypt = 0; nextDecrypt = 0; },
    });
  }

  async function createStreamWithKey({ keyHandle, streamId, contextPrefix }) {
    const { hkdfKey } = validateHandle(keyHandle);
    return createStreamWithHkdfKey(hkdfKey, { streamId, contextPrefix });
  }

  async function createStream({ secret, streamId, contextPrefix }) {
    const master = validateKey(secret);
    const hkdfKey = await subtle.importKey('raw', master, 'HKDF', false, ['deriveBits']);
    return createStreamWithHkdfKey(hkdfKey, { streamId, contextPrefix });
  }

  return Object.freeze({ encrypt, decrypt, encryptWithKey, decryptWithKey, createStream, createStreamWithKey, lock() {}, unlock() {} });
}

export function createWebCryptoDigestProvider({ cryptoImpl = globalThis.crypto } = {}) {
  if (!cryptoImpl?.subtle) throw new JULYSESError('WEBCRYPTO_UNAVAILABLE');
  return Object.freeze({
    async digest(data) { return new Uint8Array(await cryptoImpl.subtle.digest('SHA-256', asBytes(data))); },
    async verify(data, expected) {
      const actual = new Uint8Array(await cryptoImpl.subtle.digest('SHA-256', asBytes(data)));
      const supplied = asBytes(expected);
      if (actual.length !== supplied.length) return false;
      let difference = 0;
      for (let i = 0; i < actual.length; i++) difference |= actual[i] ^ supplied[i];
      actual.fill(0);
      return difference === 0;
    },
  });
}


/**
 * Volatile, non-exporting Web Crypto key provider. Keys remain as non-extractable
 * CryptoKey objects in this module's memory and are lost when the module/process
 * is discarded. Use a native JULYSES KeyProvider for durable OS-backed custody.
 */
export function createWebCryptoKeyProvider({ cryptoImpl = globalThis.crypto } = {}) {
  const subtle = cryptoImpl?.subtle;
  if (!subtle || typeof cryptoImpl.getRandomValues !== 'function') throw new JULYSESError('WEBCRYPTO_UNAVAILABLE');
  const records = new Map();
  let locked = false;
  const assertUnlocked = () => { if (locked) throw new JULYSESError('KEY_PROVIDER_LOCKED'); };
  const makeRef = () => {
    const bytes = cryptoImpl.getRandomValues(new Uint8Array(16));
    return `julyses/webcrypto/${[...bytes].map(b => b.toString(16).padStart(2, '0')).join('')}`;
  };
  async function importPair(raw) {
    const aesKey = await subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    const hkdfKey = await subtle.importKey('raw', raw, 'HKDF', false, ['deriveBits']);
    return Object.freeze({ aesKey, hkdfKey });
  }
  async function create({ keyRef = makeRef(), purpose = 'application-key', algorithm = 'AES-256-GCM', extractable = false } = {}) {
    assertUnlocked();
    if (algorithm !== 'AES-256-GCM' || extractable !== false || typeof keyRef !== 'string' || !keyRef || records.has(keyRef)) throw new JULYSESError('INVALID_KEY_REQUEST');
    const raw = cryptoImpl.getRandomValues(new Uint8Array(32));
    try { records.set(keyRef, { handle: await importPair(raw), purpose, version: 1, revoked: false }); }
    finally { raw.fill(0); }
    return { keyRef, metadata: { algorithm, purpose, version: 1, extractable: false, provider: 'webcrypto-memory' } };
  }
  async function resolveHandle({ keyRef }) {
    assertUnlocked();
    const record = records.get(keyRef);
    if (!record || record.revoked) throw new JULYSESError('KEY_UNAVAILABLE');
    return record.handle;
  }
  async function deriveKey({ parentKeyRef, keyRef = makeRef(), salt, info, purpose = 'derived-key' }) {
    assertUnlocked();
    if (records.has(keyRef)) throw new JULYSESError('KEY_ALREADY_EXISTS');
    const parent = records.get(parentKeyRef);
    if (!parent || parent.revoked) throw new JULYSESError('KEY_UNAVAILABLE');
    const material = new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: asBytes(salt), info: asBytes(info) }, parent.handle.hkdfKey, 256));
    try { records.set(keyRef, { handle: await importPair(material), purpose, version: 1, revoked: false }); }
    finally { material.fill(0); }
    return { keyRef, metadata: { algorithm: 'AES-256-GCM', purpose, version: 1, extractable: false, provider: 'webcrypto-memory' } };
  }
  async function revoke({ keyRef }) {
    assertUnlocked();
    const record = records.get(keyRef);
    if (!record) return false;
    record.revoked = true; records.delete(keyRef); return true;
  }
  async function describe({ keyRef }) {
    assertUnlocked();
    const record = records.get(keyRef);
    if (!record) throw new JULYSESError('KEY_UNAVAILABLE');
    return { keyRef, algorithm: 'AES-256-GCM', purpose: record.purpose, version: record.version, extractable: false, provider: 'webcrypto-memory' };
  }
  async function rotate({ keyRef }) {
    const old = await describe({ keyRef });
    return create({ keyRef: `${keyRef}/v${old.version + 1}`, purpose: old.purpose, algorithm: 'AES-256-GCM', extractable: false });
  }
  return Object.freeze({
    create, resolveHandle, deriveKey, revoke, describe, rotate,
    lock() { locked = true; }, unlock() { locked = false; },
  });
}
