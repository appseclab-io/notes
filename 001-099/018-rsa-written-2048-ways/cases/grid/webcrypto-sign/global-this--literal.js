// Sign with RSA through WebCrypto: RSA-PSS. globalThis.crypto. The control: written in the call.
function run({ signingKey, data }) {
  return globalThis.crypto.subtle.sign({ name: 'RSA-PSS', saltLength: 32 }, signingKey, data);
}

module.exports = { run };
