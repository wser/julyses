# JULYSES Session Provider — v0.7.0

The Rust `PskSessionProvider` derives directional traffic keys from a pre-provisioned root key and binds the tenant, security domain, peer identities, session ID, direction and sequence into authenticated data. It validates the root key purpose (`session-root` or `pre-shared-session-root`), enforces TTL, rejects replay/out-of-order packets and revokes derived keys on close.

`SecurePacket` provides bounded `JSP1` transport encoding/decoding. Frame decoding is structural only; authentication is performed by `SecureSession::unprotect`.

This is a PSK session construction, not a general network handshake. It has no forward secrecy and requires out-of-band key provisioning and agreement on session parameters. Use TLS 1.3 or a reviewed Noise/HPKE provider for untrusted networks.
