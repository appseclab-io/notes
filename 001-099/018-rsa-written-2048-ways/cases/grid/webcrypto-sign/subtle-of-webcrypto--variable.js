const { subtle } = require('node:crypto').webcrypto;

// Sign with RSA through WebCrypto: RSA-PSS. subtle taken from webcrypto of the module. The name in a variable set on another line.
function run({ signingKey, data }) {
  let name;
  name = 'RSA-PSS';
  return subtle.sign({ name: name, saltLength: 32 }, signingKey, data);
}

module.exports = { run };
