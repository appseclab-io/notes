// Sign with RSA through WebCrypto: RSA-PSS. subtle taken inside the function. The name in lower case.
function run({ signingKey, data }) {
  const { subtle } = crypto;
  return subtle.sign({ name: 'rsa-pss', saltLength: 32 }, signingKey, data);
}

module.exports = { run };
