// Runs two sessions of each file and prints what a session costs and gives.
// Everything happens inside this process: no file is read, no network is used.
const files = ['ecdh-ephemeral.js', 'mlkem-ephemeral.js', 'ecdh-static-static.js', 'mlkem-static.js'];

console.log(['file', 'messages', 'bytes sent', 'both sides agree', 'same secret next session', 'an outsider'].join('\t'));
for (const file of files) {
  const { session, outsider } = require(`./${file}`);
  const first = session();
  const second = session();
  console.log(
    [
      file,
      first.messages.length,
      first.messages.reduce((total, message) => total + message.length, 0),
      first.aliceSecret.equals(first.bobSecret) ? 'yes' : 'no',
      first.aliceSecret.equals(second.aliceSecret) ? 'yes' : 'no',
      outsider(),
    ].join('\t'),
  );
}
console.log(`Node.js ${process.version}, OpenSSL ${process.versions.openssl}`);
