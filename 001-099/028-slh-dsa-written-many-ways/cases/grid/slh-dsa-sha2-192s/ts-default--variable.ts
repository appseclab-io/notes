import crypto from 'node:crypto';

// Make an SLH-DSA key pair. TypeScript, default import. The name in a variable set on another line.
export function run() {
  let type;
  type = 'slh-dsa-sha2-192s';
  return crypto.generateKeyPairSync(type);
}
