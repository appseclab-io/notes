// Sign with RSA through WebCrypto: RSA-PSS. The global crypto, with no import. The object returned by a function.
function signingAlgorithm() {
  return { name: 'RSA-PSS', saltLength: 32 };
}

function run({ signingKey, data }) {
  return crypto.subtle.sign(signingAlgorithm(), signingKey, data);
}

module.exports = { run };
