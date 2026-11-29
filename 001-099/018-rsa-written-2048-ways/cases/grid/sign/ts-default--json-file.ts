import crypto from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import settings from './settings.json' with { type: 'json' };

// Sign with RSA: PKCS #1 v1.5 and SHA-256. TypeScript, default import, with types. The name from a JSON file of the project.
export function run({ privateKey, data }: { privateKey: KeyObject; data: Buffer }) {
  return crypto.createSign(settings.signature).update(data).sign(privateKey);
}
