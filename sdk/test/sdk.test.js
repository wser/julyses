import test from 'node:test';
import assert from 'node:assert/strict';
import { createJULYSES, MemoryStorageAdapter, UnsafeTestCryptoProvider, JULYSESError, createWebCryptoKeyProvider } from '../src/index.js';

const sharedSecret = new TextEncoder().encode('only-for-sdk-tests');
const keys = { async resolve() { return sharedSecret.slice(); } };
const make = (applicationId = 'org.example.app') => createJULYSES({
  crypto: new UnsafeTestCryptoProvider(), keys, policy: { async authorize() { return true; } },
  identity: { applicationId, tenantId: 'tenant-a', securityDomainId: 'org.example.shared-channel' },
});

test('codec seals and opens bytes with context binding', async () => {
  const julyses = make();
  const source = new TextEncoder().encode('hello JULYSES');
  const options = { segment: 'records', resource: 'record/42', purpose: 'payload', keyRef: 'key/current' };
  const sealed = await julyses.codec.seal(source, options);
  assert.notDeepEqual(sealed, source);
  assert.deepEqual(await julyses.codec.open(sealed, options), source);
  await assert.rejects(() => julyses.codec.open(sealed, { ...options, resource: 'record/43' }));
});

test('wrapped storage persists ciphertext only', async () => {
  const julyses = make();
  const backend = new MemoryStorageAdapter();
  const storage = julyses.storage.wrap(backend, { namespace: 'vault/main', keyRef: 'key/vault' });
  const value = new TextEncoder().encode('confidential document');
  await storage.put('doc-1', value);
  const raw = await backend.get('doc-1');
  assert.notDeepEqual(raw, value);
  assert.deepEqual(await storage.get('doc-1'), value);
  assert.deepEqual(await storage.list(), ['doc-1']);
  assert.equal(await storage.delete('doc-1'), true);
  assert.equal(await storage.get('doc-1'), null);
});

test('communication packet can be opened by another app in same security domain', async () => {
  const sender = make('org.example.sender');
  const receiver = make('org.example.receiver');
  const opts = { channelId: 'sync/main', messageId: 'msg-0001', direction: 'outbound', keyRef: 'key/channel' };
  const data = new TextEncoder().encode('sync payload');
  const packet = await sender.communication.protect(data, opts);
  const opened = await receiver.communication.unprotect(packet, { ...opts, direction: 'inbound' });
  assert.deepEqual(opened, data);
});

test('lifecycle lock blocks subsequent data operations', async () => {
  const julyses = make();
  julyses.lifecycle.lock();
  await assert.rejects(() => julyses.codec.seal(new Uint8Array([1]), {
    segment: 'test', resource: 'one', keyRef: 'key/1',
  }), error => error instanceof JULYSESError && error.code === 'ENGINE_LOCKED');
  julyses.lifecycle.unlock();
});

test('rejects malformed module configuration', () => {
  assert.throws(() => createJULYSES({ crypto: {}, keys, policy: { async authorize() { return true; } }, identity: { applicationId: 'a' } }), JULYSESError);
});


test('segment-specific communication API and storage type facade are available', async () => {
  const julyses = make();
  assert.equal(typeof julyses.communication.segments.websocket.protect, 'function');
  assert.equal(typeof julyses.communication.segments.ipc.receive, 'function');
  const backend = new MemoryStorageAdapter();
  const protectedBlob = julyses.storage.forType('blob', backend, { namespace: 'attachments', keyRef: 'key/blob' });
  await protectedBlob.put('image-1', new Uint8Array([9, 8, 7]));
  assert.deepEqual(await protectedBlob.get('image-1'), new Uint8Array([9, 8, 7]));
});

test('access policy is mandatory and denies by default when provider denies', async () => {
  const julyses = createJULYSES({
    crypto: new UnsafeTestCryptoProvider(), keys,
    policy: { async authorize() { return false; } },
    identity: { applicationId: 'org.example.denied' },
  });
  await assert.rejects(() => julyses.codec.seal(new Uint8Array([1]), {
    segment: 'test', resource: 'denied', keyRef: 'key/1',
  }), error => error.code === 'ACCESS_DENIED');
});

test('streaming seals chunks and authenticated final manifest; open rejects truncation', async () => {
  const julyses = make();
  const source = [new TextEncoder().encode('chunk one'), new TextEncoder().encode('chunk two')];
  const options = { segment: 'backup', resource: 'backup/2026-11-13', purpose: 'backup', keyRef: 'key/backup', chunkSize: 1024 };
  const frames = [];
  for await (const frame of julyses.streaming.seal(source, options)) frames.push(frame);
  assert.equal(frames.at(-1).kind, 'final');
  const recovered = []; let committed = false; let aborted = false;
  const sink = { async begin() {}, async write(chunk) { recovered.push(chunk.slice()); }, async commit() { committed = true; }, async abort() { aborted = true; recovered.length = 0; } };
  const result = await julyses.streaming.open(frames, options, sink);
  assert.deepEqual(recovered, source); assert.equal(committed, true); assert.equal(result.chunks, 2);
  const truncatedSink = { async begin() {}, async write() {}, async commit() { throw new Error('must not commit'); }, async abort() { aborted = true; } };
  await assert.rejects(() => julyses.streaming.open(frames.slice(0, -1), options, truncatedSink), error => error.code === 'STREAM_TRUNCATED');
  assert.equal(aborted, true);
});

test('streaming rejects reordered or missing chunks', async () => {
  const julyses = make();
  const options = { segment: 'transfer', resource: 'object/1', keyRef: 'key/transfer', chunkSize: 1024 };
  const frames = [];
  for await (const frame of julyses.streaming.seal([new Uint8Array([1]), new Uint8Array([2])], options)) frames.push(frame);
  const altered = [frames[1], frames[0], ...frames.slice(2)];
  const sink = { async begin() {}, async write() {}, async commit() {}, async abort() {} };
  await assert.rejects(() => julyses.streaming.open(altered, options, sink), error => error.code === 'STREAM_SEQUENCE_ERROR');
});

test('session facade enforces sequence replay protection and closes handles', async () => {
  const shared = new Map();
  const provider = {
    async create() {
      const id = 'session-test-1';
      const handle = { id, expiresAt: Date.now() + 60000,
        async encrypt({ data, context }) { const prefix = new TextEncoder().encode(context + '|'); const out = new Uint8Array(prefix.length + data.length); out.set(prefix); out.set(data, prefix.length); return out; },
        async decrypt({ envelope, context }) { const prefix = new TextEncoder().encode(context + '|'); if (prefix.some((b, i) => envelope[i] !== b)) throw new Error('AUTH'); return envelope.slice(prefix.length); },
        async close() { shared.set(id, 'closed'); } };
      return handle;
    },
    async accept() { throw new Error('not used in this test'); }
  };
  const julyses = createJULYSES({ crypto: new UnsafeTestCryptoProvider(), keys, policy: { async authorize() { return true; } }, sessionProvider: provider, identity: { applicationId: 'org.example.session', tenantId: 'tenant-a', securityDomainId: 'org.example.shared-channel' } });
  const session = await julyses.sessions.create({ peer: 'peer-b' });
  const packet = await session.protect(new TextEncoder().encode('session payload'));
  assert.deepEqual(await session.unprotect(packet), new TextEncoder().encode('session payload'));
  await assert.rejects(() => session.unprotect(packet), error => error.code === 'REPLAY_DETECTED');
  assert.equal(await session.close(), true);
  assert.equal(julyses.sessions.activeCount, 0);
  assert.equal(shared.get('session-test-1'), 'closed');
});

test('JULYSES branding and API version are canonical', async () => {
  const { JULYSES_API_VERSION, JULYSES_MODULE_VERSION } = await import('../src/index.js');
  assert.equal(JULYSES_API_VERSION, '1.0');
  assert.equal(JULYSES_MODULE_VERSION, '0.9.2');
  assert.equal(typeof createJULYSES, 'function');
});


test('stream resolves the master key once for the complete stream', async () => {
  let resolves = 0;
  const countingKeys = { async resolve() { resolves++; return sharedSecret.slice(); } };
  const julyses = createJULYSES({ crypto: new UnsafeTestCryptoProvider(), keys: countingKeys, policy: { async authorize() { return true; } }, identity: { applicationId: 'org.example.stream' } });
  const options = { segment: 'backup', resource: 'backup/full', keyRef: 'key/backup', chunkSize: 1024 };
  const frames = [];
  for await (const frame of julyses.streaming.seal([new Uint8Array(3000)], options)) frames.push(frame);
  assert.equal(frames.length, 4);
  assert.equal(resolves, 1);
});

test('lifecycle lock invalidates active JULYSES sessions', async () => {
  let closed = false;
  const sessionProvider = { async create() { return { id: 'lock-session', expiresAt: Date.now() + 60000, async encrypt() { return new Uint8Array([1]); }, async decrypt() { return new Uint8Array([1]); }, async close() { closed = true; } }; }, async accept() { throw new Error('unused'); } };
  const julyses = createJULYSES({ crypto: new UnsafeTestCryptoProvider(), keys, policy: { async authorize() { return true; } }, sessionProvider, identity: { applicationId: 'org.example.lock' } });
  const session = await julyses.sessions.create({ peer: 'peer' });
  julyses.lifecycle.lock();
  assert.equal(julyses.sessions.activeCount, 0);
  await Promise.resolve();
  assert.equal(closed, true);
  await assert.rejects(() => session.protect(new Uint8Array([1])), error => error.code === 'SESSION_EXPIRED');
});


test('processing pipeline decrypts, transforms and re-encrypts without returning plaintext', async () => {
  const julyses = make();
  const options = { segment: 'records', resource: 'record/99', keyRef: 'key/records', purpose: 'record' };
  const original = new TextEncoder().encode('private value');
  const sealed = await julyses.codec.seal(original, options);
  const transformed = await julyses.processing.transform(sealed, options, value => new TextEncoder().encode(new TextDecoder().decode(value).toUpperCase()));
  assert.notDeepEqual(transformed, sealed);
  assert.equal(new TextDecoder().decode(await julyses.codec.open(transformed, options)), 'PRIVATE VALUE');
});

test('communication and storage facades expose broad standard segment coverage', () => {
  const julyses = make();
  for (const name of ['https', 'grpc', 'mqtt', 'kafka', 'named-pipe', 'bluetooth', 'nfc']) assert.equal(typeof julyses.communication.segments[name].protect, 'function');
  assert.ok(julyses.storage.adapters.includes('database-page'));
  assert.ok(julyses.storage.adapters.includes('backup-manifest'));
  assert.ok(julyses.storage.adapters.includes('vector'));
});


test('session replay reservation rejects concurrent duplicate packets', async () => {
  const provider = {
    async create() {
      return { id: 'concurrent-session', expiresAt: Date.now() + 60000,
        async encrypt({ data }) { return data.slice(); },
        async decrypt({ envelope }) { await new Promise(resolve => setTimeout(resolve, 10)); return envelope.slice(); },
        async close() {} };
    }, async accept() { throw new Error('unused'); }
  };
  const julyses = createJULYSES({ crypto: new UnsafeTestCryptoProvider(), keys, policy: { async authorize() { return true; } }, sessionProvider: provider, identity: { applicationId: 'org.example.concurrent' } });
  const session = await julyses.sessions.create({ peer: 'peer' });
  const packet = await session.protect(new Uint8Array([7]));
  const results = await Promise.allSettled([session.unprotect(packet), session.unprotect(packet)]);
  assert.equal(results.filter(result => result.status === 'fulfilled').length, 1);
  assert.equal(results.filter(result => result.status === 'rejected' && result.reason.code === 'REPLAY_DETECTED').length, 1);
});

import { webcrypto } from 'node:crypto';
import { createWebCryptoProvider, createWebCryptoDigestProvider } from '../src/webcrypto-provider.js';

test('production-capable Web Crypto provider authenticates ciphertext and context', async () => {
  const cryptoProvider = createWebCryptoProvider({ cryptoImpl: webcrypto });
  const secret = webcrypto.getRandomValues(new Uint8Array(32));
  const plaintext = new TextEncoder().encode('JULYSES Web Crypto protected payload');
  const envelope = await cryptoProvider.encrypt({ data: plaintext, secret, context: 'tenant-a/vault/document-1' });
  assert.deepEqual(await cryptoProvider.decrypt({ envelope, secret, context: 'tenant-a/vault/document-1' }), plaintext);
  await assert.rejects(() => cryptoProvider.decrypt({ envelope, secret, context: 'tenant-a/vault/document-2' }), error => error.code === 'AUTHENTICATION_FAILED');
  const altered = envelope.slice(); altered[altered.length - 1] ^= 1;
  await assert.rejects(() => cryptoProvider.decrypt({ envelope: altered, secret, context: 'tenant-a/vault/document-1' }), error => error.code === 'AUTHENTICATION_FAILED');
  secret.fill(0);
});

test('JULYSES Web Crypto provider works through the public codec API', async () => {
  const secret = webcrypto.getRandomValues(new Uint8Array(32));
  const julyses = createJULYSES({
    crypto: createWebCryptoProvider({ cryptoImpl: webcrypto }),
    keys: { async resolve() { return secret.slice(); } },
    policy: { async authorize() { return true; } },
    identity: { applicationId: 'org.example.real-crypto', tenantId: 'tenant-a', securityDomainId: 'org.example.domain' },
  });
  const options = { segment: 'storage/blob', resource: 'file/alpha', purpose: 'confidential', keyRef: 'local/key-1' };
  const source = new TextEncoder().encode('real AES-256-GCM through JULYSES');
  const sealed = await julyses.codec.seal(source, options);
  assert.deepEqual(await julyses.codec.open(sealed, options), source);
  await assert.rejects(() => julyses.codec.open(sealed, { ...options, purpose: 'different-purpose' }), error => error.code === 'AUTHENTICATION_FAILED');
  secret.fill(0);
});

test('JULYSES Web Crypto streaming provider encrypts and transactionally opens chunks', async () => {
  const secret = webcrypto.getRandomValues(new Uint8Array(32));
  const julyses = createJULYSES({
    crypto: createWebCryptoProvider({ cryptoImpl: webcrypto }),
    keys: { async resolve() { return secret.slice(); } },
    policy: { async authorize() { return true; } },
    identity: { applicationId: 'org.example.stream-crypto', tenantId: 'tenant-a', securityDomainId: 'org.example.stream-domain' },
  });
  const options = { segment: 'backup', resource: 'backup/full-001', purpose: 'backup', keyRef: 'key/backup', chunkSize: 1024 };
  const source = [new TextEncoder().encode('chunk A'), new TextEncoder().encode('chunk B')];
  const frames = [];
  for await (const frame of julyses.streaming.seal(source, options)) frames.push(frame);
  const restored = [];
  let committed = false;
  const sink = { async begin() {}, async write(chunk) { restored.push(chunk.slice()); }, async commit() { committed = true; }, async abort() { restored.length = 0; } };
  const result = await julyses.streaming.open(frames, options, sink);
  assert.equal(committed, true);
  assert.equal(result.chunks, 2);
  assert.deepEqual(restored, source);
  secret.fill(0);
});

test('key creation delegates custody to the key provider and never returns key bytes', async () => {
  let received;
  const julyses = createJULYSES({
    crypto: new UnsafeTestCryptoProvider(),
    keys: { async resolve() { return sharedSecret.slice(); }, async create(input) { received = input; return { keyRef: 'vault/generated-1', metadata: { algorithm: input.algorithm } }; } },
    policy: { async authorize() { return true; } },
    identity: { applicationId: 'org.example.key-management' },
  });
  const created = await julyses.keyManagement.create({ purpose: 'database-encryption' });
  assert.equal(created.keyRef, 'vault/generated-1');
  assert.equal(received.algorithm, 'AES-256-GCM');
  assert.equal(received.extractable, false);
  assert.equal('key' in created, false);
});

test('JULYSES digest provider verifies SHA-256 and detects changed data', async () => {
  const digest = createWebCryptoDigestProvider({ cryptoImpl: webcrypto });
  const value = new TextEncoder().encode('integrity protected content');
  const hash = await digest.digest(value);
  assert.equal(await digest.verify(value, hash), true);
  assert.equal(await digest.verify(new TextEncoder().encode('changed'), hash), false);
});

test('canonical branding is enforced in module metadata', async () => {
  const { JULYSES_MODULE_VERSION } = await import('../src/index.js');
  assert.equal(JULYSES_MODULE_VERSION, '0.9.2');
});


test('Web Crypto object envelopes use fresh nonces for repeated plaintext', async () => {
  const provider = createWebCryptoProvider({ cryptoImpl: webcrypto });
  const secret = webcrypto.getRandomValues(new Uint8Array(32));
  const data = new TextEncoder().encode('same payload');
  const first = await provider.encrypt({ data, secret, context: 'same/context' });
  const second = await provider.encrypt({ data, secret, context: 'same/context' });
  assert.notDeepEqual(first, second);
  assert.deepEqual(await provider.decrypt({ envelope: first, secret, context: 'same/context' }), data);
  secret.fill(0);
});

test('Web Crypto provider rejects invalid AES-256 key sizes', async () => {
  const provider = createWebCryptoProvider({ cryptoImpl: webcrypto });
  await assert.rejects(() => provider.encrypt({ data: new Uint8Array([1]), secret: new Uint8Array(16), context: 'invalid/key' }), error => error.code === 'INVALID_KEY_LENGTH');
});

test('JULYSES refuses key-provider results that expose raw key material', async () => {
  const julyses = createJULYSES({
    crypto: new UnsafeTestCryptoProvider(),
    keys: { async resolve() { return sharedSecret.slice(); }, async create() { return { keyRef: 'bad/key', keyBytes: new Uint8Array(32) }; } },
    policy: { async authorize() { return true; } },
    identity: { applicationId: 'org.example.bad-key-provider' },
  });
  await assert.rejects(() => julyses.keyManagement.create(), error => error.code === 'KEY_PROVIDER_INVALID_RESULT');
});


test('Web Crypto providers are available from the canonical SDK entry point', async () => {
  const sdk = await import('../src/index.js');
  assert.equal(sdk.createWebCryptoProvider, createWebCryptoProvider);
  assert.equal(typeof sdk.createWebCryptoDigestProvider, 'function');
  assert.equal(sdk.createWebCryptoKeyProvider, createWebCryptoKeyProvider);
});


test('v0.6 opaque Web Crypto key handles keep key bytes out of the SDK', async () => {
  const cryptoProvider = createWebCryptoProvider({ cryptoImpl: webcrypto });
  const keyProvider = createWebCryptoKeyProvider({ cryptoImpl: webcrypto });
  const julyses = createJULYSES({
    crypto: cryptoProvider,
    keys: keyProvider,
    policy: { async authorize() { return true; } },
    identity: { applicationId: 'org.example.opaque', tenantId: 'tenant-opaque', securityDomainId: 'domain-opaque' },
  });
  const created = await julyses.keyManagement.create({ keyRef: 'opaque/document-key', purpose: 'document-encryption' });
  assert.equal(created.keyRef, 'opaque/document-key');
  assert.equal('keyBytes' in created, false);
  const options = { segment: 'storage/blob', resource: 'document/1', keyRef: created.keyRef, purpose: 'document' };
  const plain = new TextEncoder().encode('opaque key handle payload');
  const envelope = await julyses.codec.seal(plain, options);
  assert.deepEqual(await julyses.codec.open(envelope, options), plain);
  julyses.lifecycle.lock();
  await assert.rejects(() => julyses.codec.open(envelope, options), error => error.code === 'ENGINE_LOCKED');
  julyses.lifecycle.unlock();
  assert.deepEqual(await julyses.codec.open(envelope, options), plain);
  const rotated = await julyses.keyManagement.rotate(created.keyRef);
  assert.equal(rotated.keyRef, 'opaque/document-key/v2');
  const rotatedOptions = { ...options, keyRef: rotated.keyRef };
  const rotatedEnvelope = await julyses.codec.seal(plain, rotatedOptions);
  assert.deepEqual(await julyses.codec.open(rotatedEnvelope, rotatedOptions), plain);
  await julyses.keyManagement.revoke(rotated.keyRef);
  await assert.rejects(() => julyses.codec.open(rotatedEnvelope, rotatedOptions), error => error.code === 'KEY_UNAVAILABLE');
});

test('v0.6 opaque key handles support authenticated streaming', async () => {
  const cryptoProvider = createWebCryptoProvider({ cryptoImpl: webcrypto });
  const keyProvider = createWebCryptoKeyProvider({ cryptoImpl: webcrypto });
  const julyses = createJULYSES({
    crypto: cryptoProvider,
    keys: keyProvider,
    policy: { async authorize() { return true; } },
    identity: { applicationId: 'org.example.opaque-stream', tenantId: 'tenant-stream', securityDomainId: 'domain-stream' },
  });
  await julyses.keyManagement.create({ keyRef: 'opaque/stream-key', purpose: 'backup' });
  const options = { segment: 'backup', resource: 'backup/opaque-1', keyRef: 'opaque/stream-key', purpose: 'backup', chunkSize: 1024 };
  const source = [new TextEncoder().encode('part one'), new TextEncoder().encode('part two')];
  const frames = [];
  for await (const frame of julyses.streaming.seal(source, options)) frames.push(frame);
  const restored = [];
  const sink = { async begin() {}, async write(data) { restored.push(data.slice()); }, async commit() {}, async abort() { restored.length = 0; } };
  await julyses.streaming.open(frames, options, sink);
  assert.deepEqual(restored, source);
});
