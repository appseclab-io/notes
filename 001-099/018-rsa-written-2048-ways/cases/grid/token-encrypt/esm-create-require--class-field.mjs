import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { CompactEncrypt } = require('jose');

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. ES module, require made with createRequire. The name in a field of the class.
class Sealer {
  constructor() {
    this.algorithm = 'RSA-OAEP-256';
  }

  run({ publicKey, secret }) {
    return new CompactEncrypt(secret).setProtectedHeader({ alg: this.algorithm, enc: 'A256GCM' }).encrypt(publicKey);
  }
}

export function run(...args) {
  return new Sealer().run(...args);
}
