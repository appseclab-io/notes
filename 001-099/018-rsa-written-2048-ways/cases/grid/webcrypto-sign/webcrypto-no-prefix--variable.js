const { webcrypto } = require('crypto');

// Sign with RSA through WebCrypto: RSA-PSS. webcrypto taken by name from require('crypto'). The name in a variable set on another line.
function run({ signingKey, data }) {
  let name;
  name = 'RSA-PSS';
  return webcrypto.subtle.sign({ name: name, saltLength: 32 }, signingKey, data);
}

module.exports = { run };
