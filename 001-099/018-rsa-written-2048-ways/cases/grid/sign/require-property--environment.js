const createSign = require('node:crypto').createSign;

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function as a property of the require call. The name from an environment variable, with a default.
function run({ privateKey, data }) {
  return createSign(process.env.SIGNATURE || 'RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };
