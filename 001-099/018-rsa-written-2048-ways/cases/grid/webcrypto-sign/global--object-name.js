// Sign with RSA through WebCrypto: RSA-PSS. The global crypto, with no import. The object under a name, inside the function.
function run({ signingKey, data }) {
  const algorithm = { name: 'RSA-PSS', saltLength: 32 };
  return crypto.subtle.sign(algorithm, signingKey, data);
}

module.exports = { run };
