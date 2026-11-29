// A registry of display names, kept under an unlucky name.
const crypto = {
  createSign: (label) => ({ label, shown: label.replace('-', ' with ') }),
};

function run() {
  return crypto.createSign('RSA-SHA256').shown;
}

module.exports = { run };
