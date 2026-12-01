import { generateKeyPairSync } from 'node:crypto';

// Make an ML-KEM key pair. TypeScript, the function imported by name. The name as the standard writes it, turned to lower case in the call.
export function run() {
  return generateKeyPairSync('ML-KEM-1024'.toLowerCase());
}
