/** Plaintext is exposed only to this local transform callback during processing. */
export async function normalizeProtectedRecord(julyses, envelope, recordId) {
  return julyses.processing.transform(envelope, {
    segment: 'database-record',
    resource: `records/${recordId}`,
    purpose: 'business-record',
    keyRef: 'records/key/current'
  }, async plaintext => {
    const record = JSON.parse(new TextDecoder().decode(plaintext));
    record.email = String(record.email ?? '').trim().toLowerCase();
    return new TextEncoder().encode(JSON.stringify(record));
  });
}
