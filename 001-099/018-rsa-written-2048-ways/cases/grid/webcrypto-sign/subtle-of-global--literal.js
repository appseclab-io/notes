const { subtle } = globalThis.crypto;

// Sign with RSA through WebCrypto: RSA-PSS. subtle taken by name from the global. The control: written in the call.
function run({ signingKey, data }) {
  return subtle.sign({ name: 'RSA-PSS', saltLength: 32 }, signingKey, data);
}

module.exports = { run };
