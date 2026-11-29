// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle taken inside the function. The object spread from a base.
const BASE = { name: 'RSA-OAEP' };

function run({ encryptionKey, secret }) {
  const { subtle } = crypto;
  return subtle.encrypt({ ...BASE }, encryptionKey, secret);
}

module.exports = { run };
