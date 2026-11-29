const { subtle } = require('node:crypto').webcrypto;

// Sign with RSA through WebCrypto: RSA-PSS. subtle taken from webcrypto of the module. The object as the first item of a list.
const CHOICES = [{ name: 'RSA-PSS', saltLength: 32 }];

function run({ signingKey, data }) {
  return subtle.sign(CHOICES[0], signingKey, data);
}

module.exports = { run };
