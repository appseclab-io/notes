import * as jose from 'jose';
import type { KeyObject } from 'node:crypto';

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. TypeScript, namespace import, with types. One of two names, both RSA.
export function run({ publicKey, secret }: { publicKey: KeyObject; secret: Uint8Array }, other?: boolean) {
  return new jose.CompactEncrypt(secret).setProtectedHeader({ alg: other ? 'RSA-OAEP' : 'RSA-OAEP-256', enc: 'A256GCM' }).encrypt(publicKey);
}
