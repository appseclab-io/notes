const createSign = require('node:crypto').createSign;

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function as a property of the require call. The control: written in the call.
function run({ privateKey, data }) {
  return createSign('RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };
