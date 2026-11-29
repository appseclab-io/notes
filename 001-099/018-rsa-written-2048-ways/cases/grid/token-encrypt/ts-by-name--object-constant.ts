import { CompactEncrypt } from 'jose';
import type { KeyObject } from 'node:crypto';

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. TypeScript, the class imported by name, with types. The object in a constant of the file.
const HEADER = { alg: 'RSA-OAEP-256', enc: 'A256GCM' };

export function run({ publicKey, secret }: { publicKey: KeyObject; secret: Uint8Array }) {
  return new CompactEncrypt(secret).setProtectedHeader(HEADER).encrypt(publicKey);
}
