// Backend implementation example; storage remains owned by the host application.
export class HostKeyValueAdapter {
  constructor(kv) { this.kv = kv; }
  async get(key) { return this.kv.getBytes(key); }
  async put(key, value) { await this.kv.setBytes(key, value); }
  async delete(key) { return this.kv.delete(key); }
  async list(prefix = '') { return this.kv.keys(prefix); }
}

// Usage after createJULYSES(...):
// const protectedKv = julyses.storage.wrap(new HostKeyValueAdapter(hostKv), {
//   namespace: 'settings/private', keyRef: 'local-key/settings'
// });
// await protectedKv.put('profile', new TextEncoder().encode(JSON.stringify(profile)));
