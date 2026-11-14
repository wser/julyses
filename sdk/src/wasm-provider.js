/**
 * Adapter for the JULYSES wasm-bindgen class from crates/julyses-wasm.
 * Import the generated package in the host app and pass its JULYSESEngine instance.
 */
export class JULYSESWasmCryptoProvider {
  constructor(engine, { chunkBytes = 64 * 1024 } = {}) {
    if (!engine || typeof engine.encrypt !== 'function' || typeof engine.decryptToHandle !== 'function') {
      throw new TypeError('A JULYSES WASM engine instance is required');
    }
    if (!Number.isInteger(chunkBytes) || chunkBytes < 1 || chunkBytes > 64 * 1024) {
      throw new RangeError('chunkBytes must be between 1 and 65536');
    }
    this.engine = engine;
    this.chunkBytes = chunkBytes;
  }
  encrypt({ data, secret, context }) {
    return this.engine.encrypt(data, secret, context);
  }
  decrypt({ envelope, secret, context }) {
    const handle = this.engine.decryptToHandle(envelope, secret, context);
    try {
      const length = this.engine.resultLength(handle);
      const chunks = [];
      for (let offset = 0; offset < length; offset += this.chunkBytes) {
        chunks.push(this.engine.readResult(handle, offset, Math.min(this.chunkBytes, length - offset)));
      }
      const output = new Uint8Array(length);
      let offset = 0;
      for (const chunk of chunks) { output.set(chunk, offset); offset += chunk.length; chunk.fill(0); }
      return output;
    } finally {
      this.engine.release(handle);
    }
  }
  async createStream({ secret, streamId, contextPrefix }) {
    const handle = this.engine.createStream(secret, streamId, contextPrefix);
    let closed = false;
    return {
      encrypt: ({ data, sequence, context }) => {
        if (closed) throw new Error('STREAM_CLOSED');
        return this.engine.streamEncrypt(handle, sequence, data, context);
      },
      decrypt: ({ envelope, sequence, context }) => {
        if (closed) throw new Error('STREAM_CLOSED');
        return this.engine.streamDecrypt(handle, sequence, envelope, context);
      },
      close: () => { if (!closed) { closed = true; this.engine.closeStream(handle); } }
    };
  }
  lock() { this.engine.lock(); }
}
