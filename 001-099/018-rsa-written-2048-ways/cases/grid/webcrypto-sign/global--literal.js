// Sign with RSA through WebCrypto: RSA-PSS. The global crypto, with no import. The control: written in the call.
function run({ signingKey, data }) {
  return crypto.subtle.sign({ name: 'RSA-PSS', saltLength: 32 }, signingKey, data);
}

module.exports = { run };
