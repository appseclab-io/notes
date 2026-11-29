const createSign = require('node:crypto').createSign;

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function as a property of the require call. The name in a template literal with a constant inside.
function run({ privateKey, data }) {
  const bits = 256;
  return createSign(`RSA-SHA${bits}`).update(data).sign(privateKey);
}

module.exports = { run };
