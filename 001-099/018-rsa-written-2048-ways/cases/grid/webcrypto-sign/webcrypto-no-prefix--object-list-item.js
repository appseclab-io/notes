const { webcrypto } = require('crypto');

// Sign with RSA through WebCrypto: RSA-PSS. webcrypto taken by name from require('crypto'). The object as the first item of a list.
const CHOICES = [{ name: 'RSA-PSS', saltLength: 32 }];

function run({ signingKey, data }) {
  return webcrypto.subtle.sign(CHOICES[0], signingKey, data);
}

module.exports = { run };
