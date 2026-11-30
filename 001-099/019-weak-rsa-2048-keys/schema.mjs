// What CycloneDX 1.7 gives a key entry: its fields, the one for size, and whether any
// field anywhere in the schema is meant for a public exponent.
//
// usage: node schema.mjs <bom-1.7.schema.json>      (the scanner image ships it)
import { readFileSync } from 'node:fs';

const text = readFileSync(process.argv[2], 'utf8');
const schema = JSON.parse(text);

const find = (node, name) => {
  if (!node || typeof node !== 'object') return undefined;
  if (name in node) return node[name];
  for (const value of Object.values(node)) {
    const found = find(value, name);
    if (found) return found;
  }
  return undefined;
};

const key = find(schema, 'relatedCryptoMaterialProperties');
console.log(`fields of a key entry: ${Object.keys(key.properties).join(', ')}`);
console.log(`size: ${key.properties.size.description}`);
console.log(`value: ${key.properties.value.description}`);
console.log(`algorithmRef: ${key.properties.algorithmRef.description.split('\n')[0]}`);
console.log(`the word "exponent" anywhere in the schema: ${text.toLowerCase().includes('exponent') ? 'yes' : 'no'}`);
