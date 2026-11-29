// Sign with RSA through WebCrypto: RSA-PSS. The global crypto, with no import. The name in lower case.
function run({ signingKey, data }) {
  return crypto.subtle.sign({ name: 'rsa-pss', saltLength: 32 }, signingKey, data);
}

module.exports = { run };
