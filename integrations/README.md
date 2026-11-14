# Application integrations

Application adapters are optional clients of JULYSES. They may translate an application's storage or UI needs into the generic `ENCRYPT` / `DECRYPT` / `LOCK` API, but must not be imported by `julyses-core`.

Each adapter must declare its stable cryptographic `context`, caller identity, data ownership, plaintext exposure points, and recovery/migration behavior. Never add application-specific file formats, SQL, filesystem browsing, or plugin execution to the cryptographic core.
