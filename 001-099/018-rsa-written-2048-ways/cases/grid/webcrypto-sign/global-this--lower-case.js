// Sign with RSA through WebCrypto: RSA-PSS. globalThis.crypto. The name in lower case.
function run({ signingKey, data }) {
  return globalThis.crypto.subtle.sign({ name: 'rsa-pss', saltLength: 32 }, signingKey, data);
}

module.exports = { run };
