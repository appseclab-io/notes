import { CompactEncrypt } from 'jose';
import type { KeyObject } from 'node:crypto';

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. TypeScript, the class imported by name, with types. The name as the first item of a list.
const ALLOWED = ['RSA-OAEP-256', 'RSA-OAEP'];

export function run({ publicKey, secret }: { publicKey: KeyObject; secret: Uint8Array }) {
  return new CompactEncrypt(secret).setProtectedHeader({ alg: ALLOWED[0], enc: 'A256GCM' }).encrypt(publicKey);
}
