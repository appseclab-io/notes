const crypto = require('node:crypto');

// Sign with RSA through WebCrypto: RSA-PSS. The control: crypto.subtle of require('node:crypto'). The name in a variable set on another line.
function run({ signingKey, data }) {
  let name;
  name = 'RSA-PSS';
  return crypto.subtle.sign({ name: name, saltLength: 32 }, signingKey, data);
}

module.exports = { run };
