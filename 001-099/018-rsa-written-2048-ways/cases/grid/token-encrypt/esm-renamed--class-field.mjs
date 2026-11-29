import { CompactEncrypt as TokenSealer } from 'jose';

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. ES module, the class imported under another name. The name in a field of the class.
class Sealer {
  constructor() {
    this.algorithm = 'RSA-OAEP-256';
  }

  run({ publicKey, secret }) {
    return new TokenSealer(secret).setProtectedHeader({ alg: this.algorithm, enc: 'A256GCM' }).encrypt(publicKey);
  }
}

export function run(...args) {
  return new Sealer().run(...args);
}
