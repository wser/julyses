// The same JULYSES communication facade works with HTTP, WebSocket, IPC, RPC,
// queues, event buses and custom transports. The host supplies the transport.
const websocketSecurity = julyses.communication.segments.websocket;

// Sender side (inside the application):
// await websocketSecurity.send(webSocketTransport, payloadBytes, {
//   channelId: 'collaboration-room/17',
//   messageId: crypto.randomUUID(),
//   direction: 'outbound',
//   keyRef: 'key/collaboration-room'
// });

// Receiver side must use the same securityDomainId, tenant, channel, message id,
// segment and key material, while marking direction as inbound.
// const plaintext = await websocketSecurity.receive(webSocketTransport, {
//   channelId: 'collaboration-room/17',
//   direction: 'inbound',
//   keyRef: 'key/collaboration-room'
// });
