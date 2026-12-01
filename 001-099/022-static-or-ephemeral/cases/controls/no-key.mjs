import { messages } from '../lib/inputs.mjs';

for (const message of messages) {
  await crypto.subtle.digest('SHA-256', message);
}
