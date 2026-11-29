// Sign with RSA through WebCrypto: RSA-PSS. globalThis.crypto. The object in a parameter with a default value.
function run({ signingKey, data }, algorithm = { name: 'RSA-PSS', saltLength: 32 }) {
  return globalThis.crypto.subtle.sign(algorithm, signingKey, data);
}

module.exports = { run };
