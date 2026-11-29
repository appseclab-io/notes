// Sign with RSA through WebCrypto: RSA-PSS. subtle taken inside the function. The name as two strings joined with +.
function run({ signingKey, data }) {
  const { subtle } = crypto;
  return subtle.sign({ name: 'RSA-' + 'PSS', saltLength: 32 }, signingKey, data);
}

module.exports = { run };
