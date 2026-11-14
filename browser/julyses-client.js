/** Minimal client for the JULYSES local Worker API. No network or browser storage. */
export class JULYSESClient {
  #worker; #pending = new Map(); #counter = 0; #ready; #queue = Promise.resolve();
  constructor(workerUrl = new URL("./secure-worker.js", import.meta.url)) {
    this.#worker = new Worker(workerUrl, { type: "module", name: "julyses-secure-engine" });
    this.#ready = new Promise((resolve, reject) => {
      const onMessage = ({ data }) => {
        if (data?.id === "$ready" && data.ok) { this.#worker.removeEventListener("message", onMessage); resolve(); }
        if (data?.id === "$fatal") { this.#worker.removeEventListener("message", onMessage); reject(new Error(data.error)); }
      };
      this.#worker.addEventListener("message", onMessage);
    });
    this.#worker.addEventListener("message", ({ data }) => {
      if (!data || data.protocol !== "JULYSES/1" || !this.#pending.has(data.id)) return;
      const { resolve, reject } = this.#pending.get(data.id); this.#pending.delete(data.id);
      data.ok ? resolve(data.result) : reject(new Error(data.error || "JULYSES_ERROR"));
    });
    this.#worker.addEventListener("error", () => this.#rejectAll("WORKER_FAILURE"));
  }
  async #call(operation, fields = {}, transfer = []) {
    await this.#ready;
    const id = `j${++this.#counter}`;
    const task = this.#queue.then(() => new Promise((resolve, reject) => {
      this.#pending.set(id, { resolve, reject });
      this.#worker.postMessage({ protocol: "JULYSES/1", id, operation, ...fields }, transfer);
    }));
    this.#queue = task.catch(() => {});
    return task;
  }
  encrypt(data, password, context) { return this.#call("ENCRYPT", { data, password, context }, [data.buffer, password.buffer]); }
  decrypt(data, password, context) { return this.#call("DECRYPT", { data, password, context }, [data.buffer, password.buffer]); }
  async createStream({ secret, streamId, contextPrefix }) {
    const secretCopy = secret.slice(); const idCopy = streamId.slice();
    const streamHandle = await this.#call("CREATE_STREAM", { secret: secretCopy, streamId: idCopy, contextPrefix }, [secretCopy.buffer, idCopy.buffer]);
    let closed = false;
    return {
      encrypt: async ({ data, sequence, context }) => {
        if (closed) throw new Error("STREAM_CLOSED");
        const input = data.slice();
        return this.#call("STREAM_ENCRYPT", { streamHandle, sequence, data: input, context }, [input.buffer]);
      },
      decrypt: async ({ envelope, sequence, context }) => {
        if (closed) throw new Error("STREAM_CLOSED");
        const input = envelope.slice();
        return this.#call("STREAM_DECRYPT", { streamHandle, sequence, data: input, context }, [input.buffer]);
      },
      close: async () => { if (!closed) { closed = true; await this.#call("CLOSE_STREAM", { streamHandle }); } }
    };
  }
  lock() { return this.#call("LOCK"); }
  terminate() { this.#rejectAll("CLIENT_CLOSED"); this.#worker.terminate(); }
  #rejectAll(code) { for (const p of this.#pending.values()) p.reject(new Error(code)); this.#pending.clear(); }
}
