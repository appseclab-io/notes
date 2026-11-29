// Makes the keys and the certificate that the cases of uses/ read: uses/fixtures/.
// None of it is kept in the repository. The folder is ignored by git and every run
// makes new keys, so no private key is ever committed.
//
// usage: node make-fixtures.js      (after `npm ci --ignore-scripts` in uses/)
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const forge = require(path.join(__dirname, 'uses/node_modules/node-forge'));

const folder = path.join(__dirname, 'uses/fixtures');
fs.rmSync(folder, { recursive: true, force: true });
fs.mkdirSync(folder, { recursive: true });

function pair(bits) {
  return crypto.generateKeyPairSync('rsa', {
    modulusLength: bits,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

function write(name, content) {
  fs.writeFileSync(path.join(folder, name), content);
  console.log(`uses/fixtures/${name}`);
}

// The key the signature and encryption cases receive as an argument
const signing = pair(2048);
write('signing.key', signing.privateKey);
write('signing.pub', signing.publicKey);

// The key case 27 loads from a file
write('service.key', pair(3072).privateKey);

// The key and the certificate of the TLS servers: self-signed, for localhost, 30 days
const server = pair(2048);
const certificate = forge.pki.createCertificate();
certificate.publicKey = forge.pki.publicKeyFromPem(server.publicKey);
certificate.serialNumber = `01${crypto.randomBytes(8).toString('hex')}`;
certificate.validity.notBefore = new Date(Date.now() - 60 * 60 * 1000);
certificate.validity.notAfter = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);
const name = [{ name: 'commonName', value: 'localhost' }];
certificate.setSubject(name);
certificate.setIssuer(name);
certificate.setExtensions([
  { name: 'basicConstraints', cA: true },
  { name: 'keyUsage', digitalSignature: true, keyEncipherment: true, keyCertSign: true },
  { name: 'subjectAltName', altNames: [{ type: 2, value: 'localhost' }, { type: 7, ip: '127.0.0.1' }] },
]);
certificate.sign(forge.pki.privateKeyFromPem(server.privateKey), forge.md.sha256.create());
write('server.key', server.privateKey);
write('server.crt', forge.pki.certificateToPem(certificate));

// The key set a partner publishes, read by case 28. Only the public half exists here
const partner = crypto.createPublicKey(pair(2048).publicKey).export({ format: 'jwk' });
write('partner-jwks.json', `${JSON.stringify({ keys: [{ ...partner, kid: 'partner-2026', use: 'sig', alg: 'RS256' }] }, null, 2)}\n`);
