/**
 * `sessionProvider` must be a separately reviewed implementation of authenticated
 * peer key establishment and session AEAD. This example intentionally does not
 * implement or simulate a production handshake.
 */
export async function openPeerChannel(julyses, authenticatedPeerId) {
  const session = await julyses.sessions.create({
    peer: authenticatedPeerId,
    purpose: 'replication-channel',
    ttlMs: 15 * 60 * 1000
  });

  return {
    sessionId: session.id,
    protect: payload => session.protect(payload),
    unprotect: packet => session.unprotect(packet),
    close: () => session.close()
  };
}
