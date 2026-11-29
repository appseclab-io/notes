const crypto = require('node:crypto');

const { createSign } = crypto;

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function taken by name on a later line. The name in a template literal with a constant inside.
function run({ privateKey, data }) {
  const bits = 256;
  return createSign(`RSA-SHA${bits}`).update(data).sign(privateKey);
}

module.exports = { run };
