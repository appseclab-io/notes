import { CompactEncrypt } from 'jose';
import type { KeyObject } from 'node:crypto';

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. TypeScript, the class imported by name, with types. The control: written in the call.
export function run({ publicKey, secret }: { publicKey: KeyObject; secret: Uint8Array }) {
  return new CompactEncrypt(secret).setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A256GCM' }).encrypt(publicKey);
}
