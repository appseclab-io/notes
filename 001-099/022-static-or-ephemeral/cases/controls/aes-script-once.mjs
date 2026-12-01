import { messages } from '../lib/inputs.mjs';

const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
for (const message of messages) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, message);
}
