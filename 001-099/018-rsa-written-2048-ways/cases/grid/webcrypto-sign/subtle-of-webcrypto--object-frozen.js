const { subtle } = require('node:crypto').webcrypto;

// Sign with RSA through WebCrypto: RSA-PSS. subtle taken from webcrypto of the module. The object frozen, in a constant of the file.
const RSA_PSS = Object.freeze({ name: 'RSA-PSS', saltLength: 32 });

function run({ signingKey, data }) {
  return subtle.sign(RSA_PSS, signingKey, data);
}

module.exports = { run };
