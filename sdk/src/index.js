/**
 * JULYSES embeddable security module SDK.
 * This package does not install a daemon, open a port, or persist data itself.
 * The host application injects crypto, key, policy, audit, and storage/transport adapters.
 */

export const JULYSES_API_VERSION = '1.0';
export const JULYSES_MODULE_VERSION = '0.9.2';

export { createWebCryptoProvider, createWebCryptoDigestProvider, createWebCryptoKeyProvider } from './webcrypto-provider.js';

export class JULYSESError extends Error {
  constructor(code, message = code, details) {
    super(message);
    this.name = 'JULYSESError';
    this.code = code;
    if (details !== undefined) this.details = details;
  }
}

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
const bytes = value => {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  throw new JULYSESError('INVALID_BYTES');
};
const concat = (...parts) => {
  const size = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(size);
  let offset = 0;
  for (const part of parts) { out.set(part, offset); offset += part.length; }
  return out;
};
const toBase64 = data => {
  if (typeof Buffer !== 'undefined') return Buffer.from(data).toString('base64url');
  let s = ''; for (const b of data) s += String.fromCharCode(b);
  return btoa(s).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/u, '');
};
const fromBase64 = value => {
  if (typeof Buffer !== 'undefined') return new Uint8Array(Buffer.from(value, 'base64url'));
  const s = atob(value.replaceAll('-', '+').replaceAll('_', '/'));
  return Uint8Array.from(s, c => c.charCodeAt(0));
};
const assertString = (value, name, max = 512) => {
  if (typeof value !== 'string' || value.length < 1 || value.length > max || value.includes('\0')) {
    throw new JULYSESError('INVALID_ARGUMENT', `Invalid ${name}`);
  }
};
const assertAdapter = (adapter, methods, name) => {
  if (!adapter || methods.some(method => typeof adapter[method] !== 'function')) {
    throw new JULYSESError('ADAPTER_INVALID', `${name} adapter must implement: ${methods.join(', ')}`);
  }
};

/**
 * Required crypto provider contract:
 * encrypt({data: Uint8Array, secret: Uint8Array, context: string}) -> Uint8Array
 * decrypt({envelope: Uint8Array, secret: Uint8Array, context: string}) -> Uint8Array
 * The provider should be the JULYSES Rust/WASM or native core, never a toy JS cipher.
 */
export function createJULYSES(options = {}) {
  const { crypto, keys, policy, audit, identity } = options;
  assertAdapter(crypto, ['encrypt', 'decrypt'], 'crypto');
  if (!keys || (typeof keys.resolveHandle !== 'function' && typeof keys.resolve !== 'function')) throw new JULYSESError('ADAPTER_INVALID', 'key provider must implement resolveHandle (preferred) or resolve (deprecated)');
  assertAdapter(policy, ['authorize'], 'policy');
  if (audit && typeof audit.append !== 'function') throw new JULYSESError('ADAPTER_INVALID', 'audit.append is required');

  const appId = identity?.applicationId;
  assertString(appId, 'identity.applicationId');
  const tenantId = identity?.tenantId ?? 'local';
  const securityDomainId = identity?.securityDomainId ?? appId;
  assertString(tenantId, 'identity.tenantId');
  assertString(securityDomainId, 'identity.securityDomainId');
  let locked = false;
  const activeOps = new Set();

  function assertUnlocked() { if (locked) throw new JULYSESError('ENGINE_LOCKED'); }
  async function authorize(action, resource, metadata = {}) {
    assertUnlocked();
    const decision = await policy.authorize({ action, resource, identity: { applicationId: appId, tenantId }, metadata });
    if (decision !== true && decision?.allow !== true) throw new JULYSESError('ACCESS_DENIED');
  }
  async function log(event, details = {}) {
    if (audit) await audit.append({ ...details, timestamp: new Date().toISOString(), event, applicationId: appId, tenantId });
  }
  function contextFor(segment, resource, purpose) {
    assertString(segment, 'segment', 128); assertString(resource, 'resource', 1024); assertString(purpose, 'purpose', 128);
    const context = JSON.stringify(['JULYSES', JULYSES_API_VERSION, tenantId, securityDomainId, segment, purpose, resource]);
    if (encoder.encode(context).length > 1024) throw new JULYSESError('CONTEXT_TOO_LARGE');
    return context;
  }
  async function keyFor(keyRef, purpose) {
    assertString(keyRef, 'keyRef');
    const identity = { applicationId: appId, tenantId };
    // Preferred v0.7 contract: opaque provider handle, never raw key bytes.
    if (typeof keys.resolveHandle === 'function') {
      const handle = await keys.resolveHandle({ keyRef, purpose, identity });
      if (!handle || typeof handle !== 'object' || handle instanceof Uint8Array || handle instanceof ArrayBuffer) {
        throw new JULYSESError('KEY_PROVIDER_INVALID_HANDLE');
      }
      return { kind: 'opaque', handle };
    }
    // Compatibility path for v0.5 providers. Deprecated; production providers
    // should migrate to resolveHandle + crypto.encryptWithKey/decryptWithKey.
    if (typeof keys.resolve !== 'function') throw new JULYSESError('CAPABILITY_UNAVAILABLE', 'key provider must implement resolveHandle');
    const resolved = await keys.resolve({ keyRef, purpose, identity });
    if (!(resolved instanceof Uint8Array) || resolved.length < 1) throw new JULYSESError('KEY_UNAVAILABLE');
    const secret = resolved.slice();
    resolved.fill(0);
    return { kind: 'raw', secret };
  }
  function releaseKey(key) { if (key?.kind === 'raw') key.secret.fill(0); }
  async function encryptWithKey(data, key, context) {
    if (key.kind === 'opaque') {
      if (typeof crypto.encryptWithKey !== 'function') throw new JULYSESError('CAPABILITY_UNAVAILABLE', 'crypto.encryptWithKey is required for opaque key handles');
      return crypto.encryptWithKey({ data, keyHandle: key.handle, context });
    }
    return crypto.encrypt({ data, secret: key.secret, context });
  }
  async function decryptWithKey(envelope, key, context) {
    if (key.kind === 'opaque') {
      if (typeof crypto.decryptWithKey !== 'function') throw new JULYSESError('CAPABILITY_UNAVAILABLE', 'crypto.decryptWithKey is required for opaque key handles');
      return crypto.decryptWithKey({ envelope, keyHandle: key.handle, context });
    }
    return crypto.decrypt({ envelope, secret: key.secret, context });
  }
  async function seal(data, { segment, resource, purpose = 'payload', keyRef, metadata = {} }) {
    await authorize('encrypt', `${segment}:${resource}`, metadata);
    const input = bytes(data);
    const context = contextFor(segment, resource, purpose);
    const key = await keyFor(keyRef, purpose);
    try {
      const envelope = await encryptWithKey(input, key, context);
      assertUnlocked();
      await log('data.sealed', { segment, resource, keyRef, byteLength: input.length });
      return bytes(envelope);
    } finally { releaseKey(key); }
  }
  async function open(envelope, { segment, resource, purpose = 'payload', keyRef, metadata = {} }) {
    await authorize('decrypt', `${segment}:${resource}`, metadata);
    const context = contextFor(segment, resource, purpose);
    const key = await keyFor(keyRef, purpose);
    try {
      const plaintext = await decryptWithKey(bytes(envelope), key, context);
      if (locked) { bytes(plaintext).fill(0); throw new JULYSESError('ENGINE_LOCKED'); }
      await log('data.opened', { segment, resource, keyRef, byteLength: plaintext.length });
      return bytes(plaintext);
    } catch (error) {
      await log('data.open.failed', { segment, resource, keyRef, code: error?.code ?? 'AUTHENTICATION_FAILED' });
      throw error;
    } finally { releaseKey(key); }
  }
  async function runOnce(id, fn) {
    if (activeOps.has(id)) throw new JULYSESError('DUPLICATE_IN_FLIGHT_REQUEST');
    activeOps.add(id);
    try { return await fn(); } finally { activeOps.delete(id); }
  }

  const codec = Object.freeze({
    seal,
    open,
    async sealJson(value, options) {
      const serialized = encoder.encode(JSON.stringify(value));
      try { return await seal(serialized, options); } finally { serialized.fill(0); }
    },
    async openJson(envelope, options) {
      const plain = await open(envelope, options);
      try { return JSON.parse(decoder.decode(plain)); }
      catch { throw new JULYSESError('INVALID_SERIALIZED_DATA'); }
      finally { plain.fill(0); }
    },
  });

  const communication = createCommunication({ seal, open, runOnce, log, assertUnlocked });
  const storage = createStorage({ seal, open, authorize, log, assertUnlocked });
  const processing = createProcessing({ seal, open, authorize, log });
  const streaming = createStreaming({ crypto, keyFor, releaseKey, contextFor, authorize, assertUnlocked, log, identity: { applicationId: appId, tenantId, securityDomainId } });
  const sessions = createSessions({ sessionProvider: options.sessionProvider, authorize, log, isLocked: () => locked, identity: { applicationId: appId, tenantId, securityDomainId } });
  const integrity = Object.freeze({
    /** Delegate digest/signature to a vetted provider; deliberately no homemade crypto. */
    async digest(data, provider) {
      assertAdapter(provider, ['digest'], 'digest');
      return bytes(await provider.digest(bytes(data)));
    },
    async verify(data, proof, provider, metadata = {}) {
      assertAdapter(provider, ['verify'], 'integrity');
      return provider.verify(bytes(data), proof, metadata);
    },
  });
  const access = Object.freeze({ authorize: (action, resource, metadata) => authorize(action, resource, metadata) });
  const keyManagement = Object.freeze({
    async create(options = {}) {
      const algorithm = options.algorithm ?? 'AES-256-GCM';
      const purpose = options.purpose ?? 'application-key';
      if (algorithm !== 'AES-256-GCM') throw new JULYSESError('UNSUPPORTED_KEY_ALGORITHM');
      assertString(purpose, 'key purpose', 128);
      if (options.keyRef !== undefined) assertString(options.keyRef, 'keyRef');
      if (options.metadata !== undefined && (options.metadata === null || typeof options.metadata !== 'object' || Array.isArray(options.metadata))) throw new JULYSESError('INVALID_ARGUMENT', 'metadata must be an object');
      await authorize('key.create', purpose, options.metadata ?? {});
      if (typeof keys.create !== 'function') throw new JULYSESError('CAPABILITY_UNAVAILABLE', 'key provider must implement create');
      const result = await keys.create({
        algorithm,
        purpose,
        extractable: false,
        keyRef: options.keyRef,
        metadata: options.metadata ?? {},
        identity: { applicationId: appId, tenantId },
      });
      if (!result || typeof result.keyRef !== 'string' || result.keyRef.length === 0 || 'key' in result || 'keyBytes' in result || 'secret' in result) throw new JULYSESError('KEY_PROVIDER_INVALID_RESULT');
      if (result.metadata !== undefined && (result.metadata === null || typeof result.metadata !== 'object' || Array.isArray(result.metadata) || result.metadata.extractable === true)) throw new JULYSESError('KEY_PROVIDER_INVALID_RESULT');
      await log('key.created', { keyRef: result.keyRef, algorithm });
      return Object.freeze({ keyRef: result.keyRef, metadata: result.metadata ?? null });
    },
    async rotate(keyRef, options = {}) {
      await authorize('key.rotate', keyRef, options);
      if (typeof keys.rotate !== 'function') throw new JULYSESError('CAPABILITY_UNAVAILABLE');
      assertString(keyRef, 'keyRef');
      const result = await keys.rotate({ ...options, keyRef, identity: { applicationId: appId, tenantId } });
      await log('key.rotated', { keyRef }); return result;
    },
    async revoke(keyRef, options = {}) {
      await authorize('key.revoke', keyRef, options);
      if (typeof keys.revoke !== 'function') throw new JULYSESError('CAPABILITY_UNAVAILABLE');
      assertString(keyRef, 'keyRef');
      const result = await keys.revoke({ ...options, keyRef, identity: { applicationId: appId, tenantId } });
      await log('key.revoked', { keyRef }); return result;
    },
    async describe(keyRef) {
      await authorize('key.describe', keyRef);
      if (typeof keys.describe !== 'function') throw new JULYSESError('CAPABILITY_UNAVAILABLE');
      return keys.describe({ keyRef, identity: { applicationId: appId, tenantId } });
    },
  });
  const auditApi = Object.freeze({ record: log });
  const lifecycle = Object.freeze({
    lock() { locked = true; sessions.invalidateAll(); try { crypto.lock?.(); } finally { keys.lock?.(); } return true; },
    unlock() { crypto.unlock?.(); keys.unlock?.(); options.sessionProvider?.unlock?.(); locked = false; return true; },
    get isLocked() { return locked; },
    async withOperation(id, fn) { if (typeof fn !== 'function') throw new JULYSESError('INVALID_ARGUMENT'); return runOnce(id, fn); },
  });

  return Object.freeze({
    apiVersion: JULYSES_API_VERSION,
    moduleVersion: JULYSES_MODULE_VERSION,
    codec, communication, streaming, sessions, storage, processing, integrity, access, keyManagement, audit: auditApi, lifecycle,
  });
}

/**
 * JULYSES streaming API. Each chunk and the final manifest are independently
 * authenticated with a unique context. Decryption commits only after the authenticated final frame has been validated.
 */
function createStreaming({ crypto, keyFor, releaseKey, contextFor, authorize, assertUnlocked, log, identity }) {
  const MAX_CHUNK_BYTES = 1024 * 1024;
  const MAX_STREAM_BYTES = 1024 * 1024 * 1024;
  const randomId = () => {
    const c = globalThis.crypto;
    if (!c?.getRandomValues) throw new JULYSESError('SECURE_RANDOM_UNAVAILABLE');
    const b = new Uint8Array(16); c.getRandomValues(b);
    return [...b].map(x => x.toString(16).padStart(2, '0')).join('');
  };
  const validate = (options) => {
    const { resource, keyRef, segment = 'stream', purpose = 'stream-payload', chunkSize = 64 * 1024 } = options ?? {};
    assertString(resource, 'resource', 1024); assertString(keyRef, 'keyRef');
    if (!Number.isInteger(chunkSize) || chunkSize < 1024 || chunkSize > MAX_CHUNK_BYTES) throw new JULYSESError('INVALID_CHUNK_SIZE');
    return { resource, keyRef, segment, purpose, chunkSize };
  };
  async function* sealStream(source, options) {
    const cfg = validate(options); const streamId = randomId();
    await authorize('stream.write', cfg.resource, { streamId, segment: cfg.segment });
    const key = await keyFor(cfg.keyRef, cfg.purpose);
    const streamContext = JSON.stringify(['JULYSES/STREAM/1', identity.tenantId, identity.securityDomainId, cfg.segment, cfg.purpose, cfg.resource]);
    let streamCipher = null;
    let sequence = 0, totalBytes = 0;
    try {
      const streamIdBytes = Uint8Array.from(streamId.match(/../gu), pair => Number.parseInt(pair, 16));
      const createdCipher = key.kind === 'opaque'
        ? await (typeof crypto.createStreamWithKey === 'function' ? crypto.createStreamWithKey({ keyHandle: key.handle, streamId: streamIdBytes, contextPrefix: streamContext }) : Promise.reject(new JULYSESError('CAPABILITY_UNAVAILABLE', 'crypto.createStreamWithKey is required for opaque key handles')))
        : await crypto.createStream({ secret: key.secret, streamId: streamIdBytes, contextPrefix: streamContext });
      assertAdapter(createdCipher, ['encrypt', 'decrypt', 'close'], 'stream cipher');
      streamCipher = createdCipher;
      for await (const part of source) {
        const data = bytes(part);
        if (data.length === 0) continue;
        for (let offset = 0; offset < data.length; offset += cfg.chunkSize) {
          assertUnlocked();
          const chunk = data.slice(offset, Math.min(offset + cfg.chunkSize, data.length));
          totalBytes += chunk.length;
          if (totalBytes > MAX_STREAM_BYTES) { chunk.fill(0); throw new JULYSESError('STREAM_TOO_LARGE'); }
          const seq = sequence++;
          try {
            const context = contextFor(`${cfg.segment}/chunk`, `${cfg.resource}/${streamId}/${seq}`, cfg.purpose);
            const envelope = bytes(await streamCipher.encrypt({ data: chunk, sequence: seq, context }));
            assertUnlocked();
            yield Object.freeze({ protocol: 'JULYSES/STREAM/1', kind: 'chunk', streamId, sequence: seq, envelope });
          } finally { chunk.fill(0); }
        }
      }
      assertUnlocked();
      const manifest = encoder.encode(JSON.stringify({ streamId, chunks: sequence, totalBytes, tenantId: identity.tenantId, securityDomainId: identity.securityDomainId }));
      try {
        const context = contextFor(`${cfg.segment}/final`, `${cfg.resource}/${streamId}/final`, 'stream-final-manifest');
        const envelope = bytes(await streamCipher.encrypt({ data: manifest, sequence, context }));
        assertUnlocked();
        await log('stream.sealed', { resource: cfg.resource, streamId, chunks: sequence, totalBytes });
        yield Object.freeze({ protocol: 'JULYSES/STREAM/1', kind: 'final', streamId, sequence, envelope });
      } finally { manifest.fill(0); }
    } finally { try { await streamCipher?.close(); } catch { /* best-effort stream-key cleanup */ } finally { releaseKey(key); } }
  }

  async function openStream(frames, options, sink) {
    const cfg = validate(options);
    assertAdapter(sink, ['begin', 'write', 'commit', 'abort'], 'transactional stream sink');
    const iterator = frames[Symbol.asyncIterator]?.() ?? frames[Symbol.iterator]?.();
    if (!iterator) throw new JULYSESError('INVALID_STREAM');
    let expected = 0, totalBytes = 0, streamId = null, finalized = false, begun = false, completed = false, key = null, streamCipher = null;
    try {
      while (true) {
        const next = await iterator.next();
        if (next.done) break;
        const frame = next.value;
        if (finalized || frame?.protocol !== 'JULYSES/STREAM/1' || !['chunk','final'].includes(frame.kind)) throw new JULYSESError('INVALID_STREAM_FRAME');
        if (streamId === null) {
          streamId = frame.streamId; assertString(streamId, 'streamId', 128);
          if (!/^[0-9a-f]{32}$/u.test(streamId)) throw new JULYSESError('INVALID_STREAM_ID');
          await authorize('stream.read', cfg.resource, { streamId, segment: cfg.segment });
          key = await keyFor(cfg.keyRef, cfg.purpose);
          const streamContext = JSON.stringify(['JULYSES/STREAM/1', identity.tenantId, identity.securityDomainId, cfg.segment, cfg.purpose, cfg.resource]);
          const streamIdBytes = Uint8Array.from(streamId.match(/../gu), pair => Number.parseInt(pair, 16));
          const createdCipher = key.kind === 'opaque'
            ? await (typeof crypto.createStreamWithKey === 'function' ? crypto.createStreamWithKey({ keyHandle: key.handle, streamId: streamIdBytes, contextPrefix: streamContext }) : Promise.reject(new JULYSESError('CAPABILITY_UNAVAILABLE', 'crypto.createStreamWithKey is required for opaque key handles')))
            : await crypto.createStream({ secret: key.secret, streamId: streamIdBytes, contextPrefix: streamContext });
          assertAdapter(createdCipher, ['encrypt', 'decrypt', 'close'], 'stream cipher');
          streamCipher = createdCipher;
          begun = true; await sink.begin({ streamId, resource: cfg.resource });
        }
        if (frame.streamId !== streamId || frame.sequence !== expected) throw new JULYSESError('STREAM_SEQUENCE_ERROR');
        assertUnlocked();
        if (frame.kind === 'chunk') {
          const context = contextFor(`${cfg.segment}/chunk`, `${cfg.resource}/${streamId}/${expected}`, cfg.purpose);
          const plain = bytes(await streamCipher.decrypt({ envelope: bytes(frame.envelope), sequence: expected, context }));
          if (plain.length > cfg.chunkSize) { plain.fill(0); throw new JULYSESError('STREAM_CHUNK_TOO_LARGE'); }
          totalBytes += plain.length;
          if (totalBytes > MAX_STREAM_BYTES) { plain.fill(0); throw new JULYSESError('STREAM_TOO_LARGE'); }
          try { await sink.write(plain, { sequence: expected }); assertUnlocked(); }
          finally { plain.fill(0); }
          expected++;
        } else {
          const context = contextFor(`${cfg.segment}/final`, `${cfg.resource}/${streamId}/final`, 'stream-final-manifest');
          const manifestBytes = bytes(await streamCipher.decrypt({ envelope: bytes(frame.envelope), sequence: expected, context }));
          let manifest; try { manifest = JSON.parse(decoder.decode(manifestBytes)); } catch { throw new JULYSESError('INVALID_STREAM_MANIFEST'); }
          finally { manifestBytes.fill(0); }
          if (manifest.streamId !== streamId || manifest.chunks !== expected || manifest.totalBytes !== totalBytes || manifest.tenantId !== identity.tenantId || manifest.securityDomainId !== identity.securityDomainId) throw new JULYSESError('STREAM_MANIFEST_MISMATCH');
          finalized = true;
          const trailing = await iterator.next(); if (!trailing.done) throw new JULYSESError('TRAILING_STREAM_DATA');
          assertUnlocked();
          await log('stream.open.validated', { resource: cfg.resource, streamId, chunks: expected, totalBytes });
          await sink.commit({ streamId, chunks: expected, totalBytes });
          completed = true;
          return Object.freeze({ streamId, chunks: expected, totalBytes });
        }
      }
      throw new JULYSESError('STREAM_TRUNCATED');
    } catch (error) {
      if (begun) { try { await sink.abort(error); } catch { /* preserve original failure */ } }
      throw error;
    } finally {
      if (!completed && typeof iterator.return === 'function') { try { await iterator.return(); } catch { /* preserve stream result/error */ } }
      try { await streamCipher?.close(); } catch { /* best-effort stream-key cleanup */ } finally { if (key) releaseKey(key); }
    }
  }

  return Object.freeze({ seal: sealStream, open: openStream, limits: Object.freeze({ maxChunkBytes: MAX_CHUNK_BYTES, maxStreamBytes: MAX_STREAM_BYTES }) });
}

/**
 * Session cryptography is deliberately delegated to a vetted session provider
 * (e.g. Rust core backed by an audited ECDH/HPKE implementation). JULYSES never
 * exports session keys. This layer enforces policy, expiry, context binding and replay checks.
 */
function createSessions({ sessionProvider, authorize, log, isLocked, identity }) {
  const active = new Map();
  const requireProvider = method => {
    if (!sessionProvider || typeof sessionProvider[method] !== 'function') throw new JULYSESError('CAPABILITY_UNAVAILABLE', `sessionProvider.${method} is required`);
  };
  async function establish(method, input = {}) {
    requireProvider(method);
    const peer = input.peer ?? 'unspecified'; assertString(peer, 'peer', 512);
    const purpose = input.purpose ?? 'secure-session'; assertString(purpose, 'purpose', 128);
    const ttlMs = input.ttlMs ?? 15 * 60 * 1000;
    if (!Number.isInteger(ttlMs) || ttlMs < 1000 || ttlMs > 24 * 60 * 60 * 1000) throw new JULYSESError('INVALID_SESSION_TTL');
    await authorize(`session.${method}`, peer, { purpose, ttlMs });
    const raw = await sessionProvider[method]({ peer, purpose, ttlMs, identity });
    if (!raw || typeof raw.id !== 'string' || typeof raw.encrypt !== 'function' || typeof raw.decrypt !== 'function' || typeof raw.close !== 'function') throw new JULYSESError('INVALID_SESSION_PROVIDER_RESULT');
    const expiresAt = Number(raw.expiresAt ?? (Date.now() + ttlMs));
    if (!Number.isFinite(expiresAt) || expiresAt <= Date.now() || expiresAt > Date.now() + ttlMs + 5000) throw new JULYSESError('INVALID_SESSION_EXPIRY');
    if (active.has(raw.id)) throw new JULYSESError('SESSION_ID_COLLISION');
    const state = { raw, peer, purpose, expiresAt, tx: 0, rxHigh: -1, rxSeen: new Set(), rxPending: new Set(), closed: false };
    active.set(raw.id, state);
    const ensure = () => { if (state.closed || Date.now() >= state.expiresAt) { close(raw.id); throw new JULYSESError('SESSION_EXPIRED'); } };
    const api = Object.freeze({
      id: raw.id, peer, expiresAt,
      async protect(data, metadata = {}) {
        ensure(); await authorize('session.send', peer, metadata);
        if (state.tx >= Number.MAX_SAFE_INTEGER) throw new JULYSESError('SESSION_SEQUENCE_EXHAUSTED');
        const sequence = state.tx++;
        const context = JSON.stringify(['JULYSES/SESSION/1', identity.tenantId, identity.securityDomainId, raw.id, purpose, 'outbound', sequence]);
        const envelope = await raw.encrypt({ data: bytes(data), context, sequence, metadata });
        if (state.closed || isLocked()) throw new JULYSESError('ENGINE_LOCKED');
        await log('session.message.sealed', { sessionId: raw.id, sequence, peer });
        return Object.freeze({ protocol: 'JULYSES/SESSION/1', sessionId: raw.id, sequence, envelope: bytes(envelope) });
      },
      async unprotect(packet, metadata = {}) {
        ensure(); await authorize('session.receive', peer, metadata);
        if (packet?.protocol !== 'JULYSES/SESSION/1' || packet.sessionId !== raw.id || !Number.isSafeInteger(packet.sequence) || packet.sequence < 0 || packet.sequence > Number.MAX_SAFE_INTEGER || !(packet.envelope instanceof Uint8Array)) throw new JULYSESError('INVALID_SESSION_PACKET');
        const seq = packet.sequence;
        if (seq <= state.rxHigh - 4096 || state.rxSeen.has(seq) || state.rxPending.has(seq)) throw new JULYSESError('REPLAY_DETECTED');
        if (state.rxPending.size >= 4096) throw new JULYSESError('SESSION_REPLAY_WINDOW_BUSY');
        state.rxPending.add(seq);
        try {
          const context = JSON.stringify(['JULYSES/SESSION/1', identity.tenantId, identity.securityDomainId, raw.id, purpose, 'outbound', seq]);
          const plain = await raw.decrypt({ envelope: bytes(packet.envelope), context, sequence: seq, metadata });
          if (state.closed || isLocked()) { bytes(plain).fill(0); throw new JULYSESError('ENGINE_LOCKED'); }
          state.rxSeen.add(seq); state.rxHigh = Math.max(state.rxHigh, seq);
          for (const seen of state.rxSeen) if (seen <= state.rxHigh - 4096) state.rxSeen.delete(seen);
          await log('session.message.opened', { sessionId: raw.id, sequence: seq, peer });
          return bytes(plain);
        } finally { state.rxPending.delete(seq); }
      },
      close: () => close(raw.id),
    });
    return api;
  }
  async function close(id) {
    const state = active.get(id); if (!state) return false;
    state.closed = true; active.delete(id);
    try { await state.raw.close(); } finally { await log('session.closed', { sessionId: id, peer: state.peer }); }
    return true;
  }
  function invalidateAll() {
    for (const [id, state] of active) { state.closed = true; active.delete(id); try { Promise.resolve(state.raw.close()).catch(() => {}); } catch { /* best-effort provider cleanup */ } }
    try { sessionProvider?.lock?.(); } catch { /* best-effort provider cleanup */ }
  }
  return Object.freeze({ create: input => establish('create', input), accept: input => establish('accept', input), close, closeAll: async () => { for (const id of [...active.keys()]) await close(id); }, invalidateAll, get activeCount() { return active.size; } });
}

function createProcessing({ seal, open, authorize, log }) {
  return Object.freeze({
    /**
     * Authenticated decrypt-transform-encrypt pipeline. The transform callback
     * receives plaintext; callers must keep it local, avoid logging it, and return
     * bytes. Temporary input/output buffers are cleared best-effort.
     */
    async transform(envelope, options, transformFn) {
      if (typeof transformFn !== 'function') throw new JULYSESError('INVALID_TRANSFORM');
      const { segment, resource, purpose = 'payload', keyRef, metadata = {} } = options ?? {};
      await authorize('data.transform', `${segment}:${resource}`, metadata);
      const plaintext = await open(envelope, { segment, resource, purpose, keyRef, metadata });
      let output;
      try {
        output = bytes(await transformFn(plaintext));
        const protectedOutput = await seal(output, { segment, resource, purpose, keyRef, metadata: { ...metadata, transformed: true } });
        await log('data.transformed', { segment, resource, inputBytes: plaintext.length, outputBytes: output.length });
        return protectedOutput;
      } finally {
        plaintext.fill(0);
        if (output) output.fill(0);
      }
    }
  });
}

function createCommunication({ seal, open, runOnce, log, assertUnlocked }) {
  const protect = async (payload, options) => {
    const { channelId, messageId, direction, keyRef, segment = 'communication' } = options ?? {};
    assertString(channelId, 'channelId'); assertString(messageId, 'messageId');
    if (!['outbound', 'inbound'].includes(direction)) throw new JULYSESError('INVALID_DIRECTION');
    return seal(payload, { segment, resource: `${channelId}/${messageId}`, purpose: 'communication-message', keyRef, metadata: { channelId, direction } });
  };
  const unprotect = async (envelope, options) => {
    const { channelId, messageId, direction, keyRef, segment = 'communication' } = options ?? {};
    assertString(channelId, 'channelId'); assertString(messageId, 'messageId');
    if (!['outbound', 'inbound'].includes(direction)) throw new JULYSESError('INVALID_DIRECTION');
    return open(envelope, { segment, resource: `${channelId}/${messageId}`, purpose: 'communication-message', keyRef, metadata: { channelId, direction } });
  };
  const forSegment = segment => {
    assertString(segment, 'segment', 128);
    return Object.freeze({
      protect: (payload, options) => protect(payload, { ...options, segment }),
      unprotect: (envelope, options) => unprotect(envelope, { ...options, segment }),
      send: (transport, payload, options) => communicationSend(transport, payload, { ...options, segment }),
      receive: (transport, options) => communicationReceive(transport, { ...options, segment }),
    });
  };
  const communicationSend = async (transport, payload, options) => {
    assertAdapter(transport, ['send'], 'transport');
    const envelope = await protect(payload, options);
    assertUnlocked();
    await transport.send(envelope, { messageId: options.messageId, channelId: options.channelId });
    await log('communication.sent', { channelId: options.channelId, messageId: options.messageId, segment: options.segment ?? 'communication', transport: transport.kind ?? 'custom' });
    return { messageId: options.messageId, protected: true };
  };
  const communicationReceive = async (transport, options) => {
    assertAdapter(transport, ['receive'], 'transport');
    const packet = await transport.receive(options);
    if (!packet || !(packet.data instanceof Uint8Array) || !packet.messageId) throw new JULYSESError('INVALID_PACKET');
    return runOnce(`${options.channelId}/${packet.messageId}`, () => unprotect(packet.data, { ...options, messageId: packet.messageId }));
  };
  const segmentApis = Object.freeze(Object.fromEntries([
    'http', 'https', 'rest', 'graphql', 'webhook', 'websocket', 'webrtc', 'quic', 'tcp', 'udp', 'ipc', 'unix-socket', 'named-pipe', 'rpc', 'grpc', 'database-wire', 'queue', 'amqp', 'mqtt', 'kafka', 'events', 'file-transfer', 'sftp', 'email', 'smtp', 'sync', 'dns', 'serial', 'bluetooth', 'nfc', 'usb'
  ].map(name => [name, forSegment(`communication/${name}`)])));
  return Object.freeze({
    protect,
    unprotect,
    forSegment,
    segments: segmentApis,
    send: communicationSend,
    receive: communicationReceive,
    /** Adapters for HTTP, WebSocket, IPC, queues, RPC, event buses and file transfer use this contract. */
    createTransportAdapter(adapter) {
      assertAdapter(adapter, ['send', 'receive'], 'transport');
      return Object.freeze({ kind: adapter.kind ?? 'custom', send: (...args) => adapter.send(...args), receive: (...args) => adapter.receive(...args) });
    },
  });
}

function createStorage({ seal, open, authorize, log, assertUnlocked }) {
  const wrap = (adapter, config) => {
    assertAdapter(adapter, ['get', 'put', 'delete', 'list'], 'storage');
    const { namespace, keyRef, segment = 'storage' } = config ?? {};
    assertString(namespace, 'namespace'); assertString(keyRef, 'keyRef');
    const objectResource = key => `${namespace}/${key}`;
    return Object.freeze({
      async get(key, metadata = {}) {
        assertString(key, 'storage key', 2048);
        await authorize('storage.read', objectResource(key), metadata);
        const stored = await adapter.get(key);
        if (stored == null) return null;
        const data = await open(stored, { segment, resource: objectResource(key), purpose: 'storage-object', keyRef, metadata });
        await log('storage.read', { namespace, key });
        return data;
      },
      async put(key, value, metadata = {}) {
        assertString(key, 'storage key', 2048);
        await authorize('storage.write', objectResource(key), metadata);
        const envelope = await seal(value, { segment, resource: objectResource(key), purpose: 'storage-object', keyRef, metadata });
        assertUnlocked();
        await adapter.put(key, envelope, metadata);
        await log('storage.write', { namespace, key, byteLength: bytes(value).length });
        return { key, encrypted: true };
      },
      async delete(key, metadata = {}) {
        assertString(key, 'storage key', 2048);
        await authorize('storage.delete', objectResource(key), metadata);
        assertUnlocked();
        const result = await adapter.delete(key, metadata);
        await log('storage.delete', { namespace, key });
        return result;
      },
      async list(prefix = '') {
        await authorize('storage.list', `${namespace}/${prefix}`);
        assertUnlocked();
        return adapter.list(prefix);
      },
    });
  };
  const types = Object.freeze({
    keyValue: 'key-value', blob: 'blob', object: 'object', document: 'document',
    record: 'record', file: 'file', cache: 'cache', databaseField: 'database-field',
    databaseRow: 'database-row', databaseColumn: 'database-column', databaseTable: 'database-table',
    databasePage: 'database-page', databaseIndex: 'database-index', filesystem: 'filesystem',
    filesystemMetadata: 'filesystem-metadata', objectMetadata: 'object-metadata', searchIndex: 'search-index',
    vector: 'vector', queue: 'queue', message: 'message', event: 'event', log: 'log',
    config: 'config', secret: 'secret', sessionState: 'session-state', attachment: 'attachment',
    backup: 'backup', backupManifest: 'backup-manifest', backupChunk: 'backup-chunk',
    snapshot: 'snapshot', archive: 'archive', temporary: 'temporary', memory: 'memory',
  });
  const forType = (type, adapter, config) => {
    if (!Object.values(types).includes(type)) throw new JULYSESError('UNSUPPORTED_STORAGE_TYPE');
    return wrap(adapter, { ...config, segment: `storage/${type}` });
  };
  return Object.freeze({
    wrap,
    forType,
    types,
    adapters: Object.freeze(Object.values(types)),
  });
}

/** Test/development adapter only. Production apps inject their own persistence implementation. */
export class MemoryStorageAdapter {
  #map = new Map();
  async get(key) { const value = this.#map.get(key); return value ? value.slice() : null; }
  async put(key, value) { this.#map.set(key, bytes(value).slice()); }
  async delete(key) { return this.#map.delete(key); }
  async list(prefix = '') { return [...this.#map.keys()].filter(key => key.startsWith(prefix)).sort(); }
  get size() { return this.#map.size; }
}

/** Development-only deterministic mock. NEVER use for real data or production. */
export class UnsafeTestCryptoProvider {
  async encrypt({ data, secret, context }) {
    const header = encoder.encode(`TEST:${toBase64(encoder.encode(context))}:`);
    const out = new Uint8Array(data.length);
    for (let i = 0; i < data.length; i++) out[i] = data[i] ^ secret[i % secret.length] ^ (i & 255);
    return concat(header, out);
  }
  async decrypt({ envelope, secret, context }) {
    const prefix = encoder.encode(`TEST:${toBase64(encoder.encode(context))}:`);
    if (prefix.some((v, i) => envelope[i] !== v)) throw new JULYSESError('AUTHENTICATION_FAILED');
    const data = envelope.slice(prefix.length); const out = new Uint8Array(data.length);
    for (let i = 0; i < data.length; i++) out[i] = data[i] ^ secret[i % secret.length] ^ (i & 255);
    return out;
  }
  async createStream({ secret, streamId, contextPrefix }) {
    const streamSecret = bytes(secret).slice();
    const streamLabel = `${toBase64(streamId)}:${contextPrefix}`;
    let nextEncrypt = 0, nextDecrypt = 0, closed = false;
    const thisProvider = this;
    return {
      async encrypt({ data, sequence, context }) {
        if (closed || sequence !== nextEncrypt) throw new JULYSESError('INVALID_STREAM_SEQUENCE');
        const envelope = await thisProvider.encrypt({ data, secret: streamSecret, context: `${streamLabel}:${sequence}:${context}` });
        nextEncrypt++; return envelope;
      },
      async decrypt({ envelope, sequence, context }) {
        if (closed || sequence !== nextDecrypt) throw new JULYSESError('INVALID_STREAM_SEQUENCE');
        const plain = await thisProvider.decrypt({ envelope, secret: streamSecret, context: `${streamLabel}:${sequence}:${context}` });
        nextDecrypt++; return plain;
      },
      close() { closed = true; streamSecret.fill(0); }
    };
  }
  lock() {}
}
