import { CompactEncrypt } from 'jose';
import type { KeyObject } from 'node:crypto';
import settings from './settings.json' with { type: 'json' };

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. TypeScript, the class imported by name, with types. The name from a JSON file of the project.
export function run({ publicKey, secret }: { publicKey: KeyObject; secret: Uint8Array }) {
  return new CompactEncrypt(secret).setProtectedHeader({ alg: settings.keyAlgorithm, enc: 'A256GCM' }).encrypt(publicKey);
}
