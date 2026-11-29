import { CompactEncrypt } from 'jose';
import type { KeyObject } from 'node:crypto';

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. TypeScript, the class imported by name, with types. The name in a template literal with a constant inside.
export function run({ publicKey, secret }: { publicKey: KeyObject; secret: Uint8Array }) {
  const bits = 256;
  return new CompactEncrypt(secret).setProtectedHeader({ alg: `RSA-OAEP-${bits}`, enc: 'A256GCM' }).encrypt(publicKey);
}
