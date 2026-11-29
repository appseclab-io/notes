const { subtle } = require('node:crypto').webcrypto;

// Sign with RSA through WebCrypto: RSA-PSS. subtle taken from webcrypto of the module. The object spread from a base.
const BASE = { name: 'RSA-PSS' };

function run({ signingKey, data }) {
  return subtle.sign({ ...BASE, saltLength: 32 }, signingKey, data);
}

module.exports = { run };
