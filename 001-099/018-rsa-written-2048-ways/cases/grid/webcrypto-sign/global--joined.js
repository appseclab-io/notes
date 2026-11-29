// Sign with RSA through WebCrypto: RSA-PSS. The global crypto, with no import. The name as two strings joined with +.
function run({ signingKey, data }) {
  return crypto.subtle.sign({ name: 'RSA-' + 'PSS', saltLength: 32 }, signingKey, data);
}

module.exports = { run };
