// node examples/openai.mjs  (ZG_API_KEY; optionally MODEL)
import OpenAI from 'openai';
import { createGatewayFetch } from '../src/index.js';

const gateway = 'router-api.0g.ai';
// A fetch, not a dispatcher: the client uses it whatever its version or default.
const fetch = createGatewayFetch({ domains: [gateway] });
const client = new OpenAI({ baseURL: `https://${gateway}/v1`, apiKey: process.env.ZG_API_KEY, fetch });

try {
  const r = await client.chat.completions.create({ model: process.env.MODEL ?? 'glm-5', messages: [{ role: 'user', content: 'Say hi.' }] });
  console.log(r.choices[0].message.content);
} catch (e) {
  console.error(e.cause?.cause?.message ?? e.cause?.message ?? e.message);
  process.exitCode = 1;
} finally {
  await fetch.close();
}
