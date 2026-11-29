// Sign with RSA through WebCrypto: RSA-PSS. subtle taken inside the function. The object returned by a function.
function signingAlgorithm() {
  return { name: 'RSA-PSS', saltLength: 32 };
}

function run({ signingKey, data }) {
  const { subtle } = crypto;
  return subtle.sign(signingAlgorithm(), signingKey, data);
}

module.exports = { run };
