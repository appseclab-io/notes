import * as jose from 'jose';
import settings from './settings.json' with { type: 'json' };

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. ES module, namespace import. The name from a JSON file of the project.
export function run({ publicKey, secret }) {
  return new jose.CompactEncrypt(secret).setProtectedHeader({ alg: settings.keyAlgorithm, enc: 'A256GCM' }).encrypt(publicKey);
}
