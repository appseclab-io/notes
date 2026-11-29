const node_crypto_1 = require('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The control: the module in a variable, the call written plain.
function run({ privateKey, data }) {
  return node_crypto_1.createSign('RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };
