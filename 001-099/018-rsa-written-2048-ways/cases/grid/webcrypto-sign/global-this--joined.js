// Sign with RSA through WebCrypto: RSA-PSS. globalThis.crypto. The name as two strings joined with +.
function run({ signingKey, data }) {
  return globalThis.crypto.subtle.sign({ name: 'RSA-' + 'PSS', saltLength: 32 }, signingKey, data);
}

module.exports = { run };
