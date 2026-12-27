import { generateKeyPairSync } from 'node:crypto';

// Make an SLH-DSA key pair. TypeScript, the function imported by name. The name in a variable set on another line.
export function run() {
  let type;
  type = 'slh-dsa-shake-128f';
  return generateKeyPairSync(type);
}
