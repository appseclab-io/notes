const webCrypto = globalThis.crypto;
const { RSA_PSS } = require('./settings.js');

// Sign with RSA through WebCrypto: RSA-PSS. The global under another name. The object from another file of the project.
function run({ signingKey, data }) {
  return webCrypto.subtle.sign(RSA_PSS, signingKey, data);
}

module.exports = { run };
