// Sign with RSA through WebCrypto: RSA-PSS. subtle taken inside the function. The object under a name, inside the function.
function run({ signingKey, data }) {
  const { subtle } = crypto;
  const algorithm = { name: 'RSA-PSS', saltLength: 32 };
  return subtle.sign(algorithm, signingKey, data);
}

module.exports = { run };
