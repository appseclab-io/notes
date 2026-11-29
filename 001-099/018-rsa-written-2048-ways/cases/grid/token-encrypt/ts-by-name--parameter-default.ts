import { CompactEncrypt } from 'jose';
import type { KeyObject } from 'node:crypto';

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. TypeScript, the class imported by name, with types. The name in a parameter with a default value.
export function run({ publicKey, secret }: { publicKey: KeyObject; secret: Uint8Array }, algorithm = 'RSA-OAEP-256') {
  return new CompactEncrypt(secret).setProtectedHeader({ alg: algorithm, enc: 'A256GCM' }).encrypt(publicKey);
}
