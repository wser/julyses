# Obsidian adapter — planned

The Obsidian plugin will be an optional JULYSES client, not a dependency of the engine. Preferred design: a thin plugin adapter communicating with a separately installed JULYSES Native Broker over authenticated OS IPC. A Worker/WASM instance inside the Obsidian process is a weaker fallback only; it does not isolate the engine from other code in that process.

The adapter must define vault-specific context identifiers, explicit plaintext exposure points, lifecycle/lock behavior, and recovery semantics. It must not embed master keys or bypass the JULYSES API.
