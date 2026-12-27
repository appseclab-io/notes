import crypto from 'node:crypto';

// Make an SLH-DSA key pair. ES module, default import. The name in a parameter with a default value.
export function run(_input, type = 'slh-dsa-shake-128s') {
  return crypto.generateKeyPairSync(type);
}
