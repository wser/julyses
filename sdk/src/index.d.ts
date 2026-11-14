export type Bytes = Uint8Array;
export interface StreamCipherHandle { encrypt(input: {data: Bytes; sequence: number; context: string}): Promise<Bytes> | Bytes; decrypt(input: {envelope: Bytes; sequence: number; context: string}): Promise<Bytes> | Bytes; close(): Promise<void> | void; }
export const JULYSES_API_VERSION: '1.0';
export const JULYSES_MODULE_VERSION: '0.9.1';
export interface OpaqueKeyHandle { readonly aesKey?: CryptoKey; readonly hkdfKey?: CryptoKey; readonly [key: string]: unknown; }
export interface CryptoProvider {
  createStream?(input: {secret: Bytes; streamId: Bytes; contextPrefix: string}): Promise<StreamCipherHandle> | StreamCipherHandle;
  createStreamWithKey?(input: {keyHandle: OpaqueKeyHandle; streamId: Bytes; contextPrefix: string}): Promise<StreamCipherHandle> | StreamCipherHandle;
  encryptWithKey?(input: {data: Bytes; keyHandle: OpaqueKeyHandle; context: string}): Promise<Bytes> | Bytes;
  decryptWithKey?(input: {envelope: Bytes; keyHandle: OpaqueKeyHandle; context: string}): Promise<Bytes> | Bytes;
  encrypt?(input: { data: Bytes; secret: Bytes; context: string }): Promise<Bytes> | Bytes;
  decrypt?(input: { envelope: Bytes; secret: Bytes; context: string }): Promise<Bytes> | Bytes;
  lock?(): void;
  unlock?(): void;
}
export interface KeyProvider {
  /** Preferred v0.7 interface: returns an opaque handle, never raw key bytes. */
  resolveHandle?(input: { keyRef: string; purpose: string; identity: { applicationId: string; tenantId: string } }): Promise<OpaqueKeyHandle> | OpaqueKeyHandle;
  /** Deprecated v0.5 compatibility interface. Do not use in production providers. */
  resolve?(input: { keyRef: string; purpose: string; identity: { applicationId: string; tenantId: string } }): Promise<Bytes> | Bytes;
  create?(input: { keyRef?: string; algorithm: string; purpose: string; extractable: false; metadata: object; identity: { applicationId: string; tenantId: string } }): Promise<{ keyRef: string; metadata?: object }> | { keyRef: string; metadata?: object };
  create?(input: { keyRef?: string; algorithm: 'AES-256-GCM'; purpose: string; extractable: false; metadata: object; identity: { applicationId: string; tenantId: string } }): Promise<{ keyRef: string; metadata?: object }> | { keyRef: string; metadata?: object };
  deriveKey?(input: { parentKeyRef: string; keyRef?: string; salt: Bytes; info: Bytes; purpose?: string }): Promise<{ keyRef: string; metadata?: object }>;
  rotate?(input: { keyRef: string; identity: { applicationId: string; tenantId: string }; [key: string]: unknown }): Promise<unknown>;
  revoke?(input: { keyRef: string; identity: { applicationId: string; tenantId: string }; [key: string]: unknown }): Promise<unknown>;
  describe?(input: { keyRef: string; identity: { applicationId: string; tenantId: string } }): Promise<unknown>;
  lock?(): void;
  unlock?(): void;
}
export interface PolicyProvider { authorize(input: { action: string; resource: string; identity: { applicationId: string; tenantId: string }; metadata: object }): Promise<boolean | { allow: boolean; reason?: string }>; }
export interface AuditProvider { append(event: object): Promise<void> | void; }
export interface StorageAdapter {
  get(key: string): Promise<Bytes | null>; put(key: string, value: Bytes, metadata?: object): Promise<void>;
  delete(key: string, metadata?: object): Promise<boolean | void>; list(prefix?: string): Promise<string[]>;
}
export interface TransportAdapter {
  kind?: string; send(data: Bytes, metadata: { messageId: string; channelId: string }): Promise<void>;
  receive(options?: object): Promise<{ data: Bytes; messageId: string } | null>;
}
export interface SessionCryptoHandle { id: string; expiresAt?: number; encrypt(input: {data: Bytes; context: string; sequence: number; metadata?: object}): Promise<Bytes> | Bytes; decrypt(input: {envelope: Bytes; context: string; sequence: number; metadata?: object}): Promise<Bytes> | Bytes; close(): Promise<void> | void; }
export interface SessionProvider { create(input: object): Promise<SessionCryptoHandle>; accept(input: object): Promise<SessionCryptoHandle>; lock?(): void; unlock?(): void; }
export interface TransactionalStreamSink { begin(input: {streamId: string; resource: string}): Promise<void> | void; write(chunk: Bytes, metadata: {sequence: number}): Promise<void> | void; commit(manifest: {streamId: string; chunks: number; totalBytes: number}): Promise<void> | void; abort(error: unknown): Promise<void> | void; }
export interface JULYSESOptions { crypto: CryptoProvider; keys: KeyProvider; policy: PolicyProvider; sessionProvider?: SessionProvider; audit?: AuditProvider; identity: { applicationId: string; tenantId?: string; securityDomainId?: string }; }
export interface SealOptions { segment: string; resource: string; purpose?: string; keyRef: string; metadata?: object; }
export interface CommunicationOptions { channelId: string; messageId: string; direction: 'inbound' | 'outbound'; keyRef: string; segment?: string; }
export interface CommunicationSegmentApi { protect(data: Bytes, options: Omit<CommunicationOptions, 'segment'>): Promise<Bytes>; unprotect(data: Bytes, options: Omit<CommunicationOptions, 'segment'>): Promise<Bytes>; send(adapter: TransportAdapter, data: Bytes, options: Omit<CommunicationOptions, 'segment'>): Promise<object>; receive(adapter: TransportAdapter, options: Omit<CommunicationOptions, 'segment' | 'messageId'>): Promise<Bytes>; }
export function createWebCryptoProvider(options?: { cryptoImpl?: Crypto }): CryptoProvider;
export function createWebCryptoDigestProvider(options?: { cryptoImpl?: Crypto }): { digest(data: Bytes): Promise<Bytes>; verify(data: Bytes, expected: Bytes): Promise<boolean> };
export function createWebCryptoKeyProvider(options?: { cryptoImpl?: Crypto }): KeyProvider & { create(input?: {keyRef?: string; purpose?: string; algorithm?: 'AES-256-GCM'; extractable?: false}): Promise<{keyRef: string; metadata: object}>; resolveHandle(input: {keyRef: string}): Promise<OpaqueKeyHandle>; deriveKey(input: {parentKeyRef: string; keyRef?: string; salt: Bytes; info: Bytes; purpose?: string}): Promise<{keyRef: string; metadata: object}> };
export class JULYSESError extends Error { code: string; details?: unknown; }
export class MemoryStorageAdapter implements StorageAdapter { get(key: string): Promise<Bytes | null>; put(key: string, value: Bytes): Promise<void>; delete(key: string): Promise<boolean>; list(prefix?: string): Promise<string[]>; readonly size: number; }
export class UnsafeTestCryptoProvider implements CryptoProvider { encrypt(input: {data: Bytes; secret: Bytes; context: string}): Bytes; decrypt(input: {envelope: Bytes; secret: Bytes; context: string}): Bytes; lock(): void; }
export function createJULYSES(options: JULYSESOptions): {
  apiVersion: string; moduleVersion: string;
  codec: { seal(data: Bytes, options: SealOptions): Promise<Bytes>; open(data: Bytes, options: SealOptions): Promise<Bytes>; sealJson(value: unknown, options: SealOptions): Promise<Bytes>; openJson(data: Bytes, options: SealOptions): Promise<unknown> };
  streaming: { seal(source: AsyncIterable<Bytes> | Iterable<Bytes>, options: SealOptions & {chunkSize?: number}): AsyncIterable<{protocol: 'JULYSES/STREAM/1'; kind: 'chunk'|'final'; streamId: string; sequence: number; envelope: Bytes}>; open(frames: AsyncIterable<unknown> | Iterable<unknown>, options: SealOptions & {chunkSize?: number}, sink: TransactionalStreamSink): Promise<{streamId: string; chunks: number; totalBytes: number}>; limits: {maxChunkBytes: number; maxStreamBytes: number} };
  sessions: { create(input: {peer: string; purpose?: string; ttlMs?: number}): Promise<{id: string; peer: string; expiresAt: number; protect(data: Bytes, metadata?: object): Promise<object>; unprotect(packet: object, metadata?: object): Promise<Bytes>; close(): Promise<boolean>}>; accept(input: {peer: string; purpose?: string; ttlMs?: number}): Promise<{id: string; peer: string; expiresAt: number; protect(data: Bytes, metadata?: object): Promise<object>; unprotect(packet: object, metadata?: object): Promise<Bytes>; close(): Promise<boolean>}>; close(id: string): Promise<boolean>; closeAll(): Promise<void>; invalidateAll(): void; readonly activeCount: number };
  communication: { protect(data: Bytes, options: CommunicationOptions): Promise<Bytes>; unprotect(data: Bytes, options: CommunicationOptions): Promise<Bytes>; send(adapter: TransportAdapter, data: Bytes, options: CommunicationOptions): Promise<object>; receive(adapter: TransportAdapter, options: Omit<CommunicationOptions, 'messageId'>): Promise<Bytes>; forSegment(segment: string): CommunicationSegmentApi; segments: Readonly<Record<string, CommunicationSegmentApi>>; createTransportAdapter(adapter: TransportAdapter): TransportAdapter };
  processing: { transform(envelope: Bytes, options: SealOptions, transform: (plaintext: Bytes) => Promise<Bytes> | Bytes): Promise<Bytes> };
  storage: { wrap(adapter: StorageAdapter, config: { namespace: string; keyRef: string; segment?: string }): StorageAdapter; adapters: readonly string[]; types: Readonly<Record<string, string>>; forType(type: string, adapter: StorageAdapter, config: { namespace: string; keyRef: string }): StorageAdapter };
  integrity: { digest(data: Bytes, provider: { digest(data: Bytes): Promise<Bytes> | Bytes }): Promise<Bytes>; verify(data: Bytes, proof: unknown, provider: { verify(data: Bytes, proof: unknown, metadata?: object): Promise<boolean> | boolean }, metadata?: object): Promise<boolean> | boolean };
  access: { authorize(action: string, resource: string, metadata?: object): Promise<void> };
  keyManagement: { create(options?: { keyRef?: string; algorithm?: string; purpose?: string; metadata?: object }): Promise<{ keyRef: string; metadata: object | null }>; rotate(keyRef: string, options?: object): Promise<unknown>; revoke(keyRef: string, options?: object): Promise<unknown>; describe(keyRef: string): Promise<unknown> };
  audit: { record(event: string, details?: object): Promise<void> };
  lifecycle: { lock(): boolean; unlock(): boolean; readonly isLocked: boolean; withOperation<T>(id: string, fn: () => Promise<T> | T): Promise<T> };
};
