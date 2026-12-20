import { createHash } from 'node:crypto';

// Only call with claims returned by a configured server-side identity verifier.
export function reportOwnerKey(identity) {
  const { issuer, subject } = identity ?? {};
  const valid = value => typeof value === 'string' && value.length <= 512 && value.trim().length > 0;
  if (!valid(issuer) || !valid(subject)) return null;
  return createHash('sha256').update(JSON.stringify([issuer, subject])).digest('hex');
}
