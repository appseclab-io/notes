// Sign with RSA through WebCrypto: RSA-PSS. globalThis.crypto. The object under a name, inside the function.
function run({ signingKey, data }) {
  const algorithm = { name: 'RSA-PSS', saltLength: 32 };
  return globalThis.crypto.subtle.sign(algorithm, signingKey, data);
}

module.exports = { run };
