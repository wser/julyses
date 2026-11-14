import init, { JULYSESEngine } from "./pkg/julyses_wasm.js";

const MAX_BYTES = 256 * 1024 * 1024;
const CHUNK = 64 * 1024;
let engine;
let busy = false;
const bytes = value => value instanceof Uint8Array && value.byteLength <= MAX_BYTES;
const reply = (id, payload, transfer = []) => self.postMessage({ protocol: "JULYSES/1", id, ...payload }, transfer);

async function boot() { await init(); engine = new JULYSESEngine(); reply("$ready", { ok: true, operation: "READY" }); }
const ready = boot().catch(() => reply("$fatal", { ok: false, error: "ENGINE_INIT_FAILED" }));

self.addEventListener("message", async ({ data: msg }) => {
  if (!msg || msg.protocol !== "JULYSES/1" || typeof msg.id !== "string" || msg.id.length > 80) return;
  if (busy) return reply(msg.id, { ok: false, error: "ENGINE_BUSY" });
  busy = true;
  let handle = 0;
  try {
    await ready;
    if (!engine) throw new Error("ENGINE_NOT_READY");
    if (msg.operation === "LOCK") { engine.lock(); return reply(msg.id, { ok: true, result: true }); }
    if (msg.operation === "ENCRYPT") {
      if (!bytes(msg.data) || !bytes(msg.password) || !msg.password.length || typeof msg.context !== "string") throw new Error("INVALID_INPUT");
      const out = engine.encrypt(msg.data, msg.password, msg.context);
      return reply(msg.id, { ok: true, result: out }, [out.buffer]);
    }
    if (msg.operation === "DECRYPT") {
      if (!bytes(msg.data) || !bytes(msg.password) || !msg.password.length || typeof msg.context !== "string") throw new Error("INVALID_INPUT");
      handle = engine.decryptToHandle(msg.data, msg.password, msg.context);
      const length = engine.resultLength(handle);
      if (length > MAX_BYTES) throw new Error("RESULT_TOO_LARGE");
      const out = new Uint8Array(length);
      for (let offset = 0; offset < length; offset += CHUNK) {
        const part = engine.readResult(handle, offset, Math.min(CHUNK, length - offset));
        out.set(part, offset); part.fill(0);
      }
      return reply(msg.id, { ok: true, result: out }, [out.buffer]);
    }
    if (msg.operation === "CREATE_STREAM") {
      if (!bytes(msg.secret) || msg.secret.length < 16 || !bytes(msg.streamId) || msg.streamId.length !== 16 || typeof msg.contextPrefix !== "string") throw new Error("INVALID_STREAM_INPUT");
      const streamHandle = engine.createStream(msg.secret, msg.streamId, msg.contextPrefix);
      return reply(msg.id, { ok: true, result: streamHandle });
    }
    if (msg.operation === "STREAM_ENCRYPT" || msg.operation === "STREAM_DECRYPT") {
      if (!Number.isInteger(msg.streamHandle) || !Number.isInteger(msg.sequence) || msg.sequence < 0 || msg.sequence > 0xffffffff || !bytes(msg.data) || typeof msg.context !== "string") throw new Error("INVALID_STREAM_INPUT");
      const out = msg.operation === "STREAM_ENCRYPT"
        ? engine.streamEncrypt(msg.streamHandle, msg.sequence, msg.data, msg.context)
        : engine.streamDecrypt(msg.streamHandle, msg.sequence, msg.data, msg.context);
      return reply(msg.id, { ok: true, result: out }, [out.buffer]);
    }
    if (msg.operation === "CLOSE_STREAM") {
      if (!Number.isInteger(msg.streamHandle)) throw new Error("INVALID_STREAM_HANDLE");
      return reply(msg.id, { ok: true, result: engine.closeStream(msg.streamHandle) });
    }
    throw new Error("OPERATION_NOT_ALLOWED");
  } catch (e) {
    const code = /^[A-Z_]{3,40}$/.test(e?.message || "") ? e.message : "OPERATION_FAILED";
    reply(msg.id, { ok: false, error: code });
  } finally {
    if (handle) engine?.release(handle);
    try { msg.data?.fill?.(0); msg.password?.fill?.(0); msg.secret?.fill?.(0); } catch {}
    busy = false;
  }
});
