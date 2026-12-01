// What the settings screen shows for each name.
const LABELS = { 'ml-kem-512': 'category 1', 'ml-kem-768': 'category 3', 'ml-kem-1024': 'category 5' };

function run() {
  return Object.keys(LABELS).map((name) => `${name}: ${LABELS[name]}`);
}

module.exports = { run };
