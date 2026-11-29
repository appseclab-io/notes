const { webcrypto } = require('crypto');

// Sign with RSA through WebCrypto: RSA-PSS. webcrypto taken by name from require('crypto'). The object spread from a base.
const BASE = { name: 'RSA-PSS' };

function run({ signingKey, data }) {
  return webcrypto.subtle.sign({ ...BASE, saltLength: 32 }, signingKey, data);
}

module.exports = { run };
