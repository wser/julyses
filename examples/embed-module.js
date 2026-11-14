// Illustrative integration. Replace all providers with audited production adapters.
import { createJULYSES } from '../sdk/src/index.js';
import { JULYSESWasmCryptoProvider } from '../sdk/src/wasm-provider.js';

export function createAppSecurity({ wasmEngine, keyProvider, policyProvider, auditSink, appId }) {
  return createJULYSES({
    crypto: new JULYSESWasmCryptoProvider(wasmEngine),
    keys: keyProvider,
    policy: policyProvider,
    audit: auditSink,
    identity: {
      applicationId: appId,
      tenantId: 'local',
      securityDomainId: `${appId}.security-domain`
    }
  });
}
