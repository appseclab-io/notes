const crypto = require('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The control: const crypto = require('node:crypto'). The name in a parameter with a default value.
function run({ privateKey, data }, algorithm = 'RSA-SHA256') {
  return crypto.createSign(algorithm).update(data).sign(privateKey);
}

module.exports = { run };
