const node_crypto_1 = require('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The call as TypeScript and esbuild write an import by name: (0, module.fn)(…).
function run({ privateKey, data }) {
  return (0, node_crypto_1.createSign)('RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };
