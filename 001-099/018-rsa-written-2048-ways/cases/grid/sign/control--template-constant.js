const crypto = require('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The control: const crypto = require('node:crypto'). The name in a template literal with a constant inside.
function run({ privateKey, data }) {
  const bits = 256;
  return crypto.createSign(`RSA-SHA${bits}`).update(data).sign(privateKey);
}

module.exports = { run };
