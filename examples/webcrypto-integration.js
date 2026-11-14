/**
 * Example JULYSES embedding with the concrete platform Web Crypto provider.
 * Supply a real platform-backed key provider, fail-closed policy provider and audit sink.
 */
import { createJULYSES, createWebCryptoProvider } from '../sdk/src/index.js';

export function createApplicationSecurity({ keyProvider, policyProvider, auditSink }) {
  if (!keyProvider || !policyProvider) throw new TypeError('A key provider and policy provider are required');

  return createJULYSES({
    crypto: createWebCryptoProvider(),
    keys: keyProvider,
    policy: policyProvider,
    audit: auditSink,
    identity: {
      applicationId: 'org.example.application',
      tenantId: 'local-user',
      securityDomainId: 'org.example.application.confidential-data',
    },
  });
}

export async function protectCustomerEmail(julyses, customerId, email) {
  const resource = `customers/${customerId}/email`;
  return julyses.codec.seal(new TextEncoder().encode(email), {
    segment: 'database-field',
    resource,
    purpose: 'personal-data',
    keyRef: 'platform-keystore/customer-data/current',
  });
}
