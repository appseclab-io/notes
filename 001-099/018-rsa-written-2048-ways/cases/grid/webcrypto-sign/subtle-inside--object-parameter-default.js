// Sign with RSA through WebCrypto: RSA-PSS. subtle taken inside the function. The object in a parameter with a default value.
function run({ signingKey, data }, algorithm = { name: 'RSA-PSS', saltLength: 32 }) {
  const { subtle } = crypto;
  return subtle.sign(algorithm, signingKey, data);
}

module.exports = { run };
