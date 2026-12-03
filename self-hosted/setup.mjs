import { randomBytes, randomUUID, createHash } from 'node:crypto';
import { writeFile } from 'node:fs/promises';
const token = `prox_test_local_${randomBytes(24).toString('base64url')}`;
const integration = randomUUID();
const config = { workspaceId: randomUUID(), environment: 'sandbox', keys: [{ sha256: createHash('sha256').update(token).digest('hex'), scopes: ['review:write', 'reviews:read', 'monitor:write'], integrationIds: [integration] }] };
await writeFile('gateway.config.json', JSON.stringify(config, null, 2) + '\n', { mode: 0o600, flag: 'wx' });
await writeFile('client.env', `PROXIMUS_API_KEY=${token}\nPROXIMUS_BASE_URL=http://127.0.0.1:8787\nPROXIMUS_INTEGRATION_ID=${integration}\n`, { mode: 0o600, flag: 'wx' });
console.log('Created gateway.config.json and client.env. Keep client.env private. No existing configuration was overwritten.');
