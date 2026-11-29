import * as jose from 'jose';
import type { KeyObject } from 'node:crypto';

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. TypeScript, namespace import, with types. The object under a name, inside the function.
export function run({ publicKey, secret }: { publicKey: KeyObject; secret: Uint8Array }) {
  const header = { alg: 'RSA-OAEP-256', enc: 'A256GCM' };
  return new jose.CompactEncrypt(secret).setProtectedHeader(header).encrypt(publicKey);
}
