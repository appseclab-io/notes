const { RSA_PSS } = require('./settings.js');

// Sign with RSA through WebCrypto: RSA-PSS. subtle taken inside the function. The object from another file of the project.
function run({ signingKey, data }) {
  const { subtle } = crypto;
  return subtle.sign(RSA_PSS, signingKey, data);
}

module.exports = { run };
