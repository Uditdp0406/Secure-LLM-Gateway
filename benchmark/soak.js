#!/usr/bin/env node
/**
 * Sustained load against the real server, watching memory.
 *
 * The in-process fallback store used to grow without bound: expiry was lazy, so
 * a key written and never read again was held forever, and `conversationId`
 * comes straight from the caller's body or header. That was fixed with a sweep
 * plus a cap - but the fix was only ever measured by calling `appendTurn`
 * directly in a bare process.
 *
 * Two things were therefore unverified, and both are the kind that fail
 * quietly: whether the sweep timer fires at all inside a running server (it is
 * `unref`'d, which is correct and also exactly how a timer ends up never
 * running), and whether memory actually plateaus rather than merely growing
 * more slowly.
 *
 *   node benchmark/soak.js                  # 150s, default 60s sweep, 15m TTL
 *   node benchmark/soak.js --seconds=90 --ttl=5000 --sweep=10000
 *
 * A short --ttl exercises the sweep; the default exercises the cap, because
 * nothing expires inside a short run.
 */

const arg = (name, fallback) => {
  const hit = process.argv.find((a) => a.startsWith(`--${name}=`));
  return hit ? Number(hit.split('=')[1]) : fallback;
};

const SECONDS = arg('seconds', 150);
const CONCURRENCY = arg('concurrency', 16);
const TTL_MS = arg('ttl', 0);
const SWEEP_MS = arg('sweep', 0);

process.env.NODE_ENV = 'test';
process.env.LOG_LEVEL = 'error';
process.env.GATEWAY_API_KEY = 'soak-gateway-key';
process.env.JWT_SECRET = 'soak-jwt-secret';
process.env.OPENAI_API_KEY = '';
process.env.ANTHROPIC_API_KEY = '';
process.env.REDIS_URL = '';
process.env.USER_MAX_RPM = '100000000';
process.env.CACHE_ENABLED = 'false';
if (TTL_MS) process.env.SECURITY_CONVERSATION_TTL_MS = String(TTL_MS);
if (SWEEP_MS) process.env.FALLBACK_SWEEP_MS = String(SWEEP_MS);

const jwt = require('jsonwebtoken');
const redis = require('../src/utils/redisClient');

async function main() {
  const app = require('../src/api/server');
  const server = app.listen(0);
  await new Promise((r) => server.once('listening', r));
  const { port } = server.address();
  const url = `http://127.0.0.1:${port}/v1/completion`;
  const token = jwt.sign(
    { id: 'soak', role: 'user', email: 's@test.local' },
    'soak-jwt-secret',
    { expiresIn: '2h' }
  );

  console.log('\nSOAK');
  console.log(`  ${SECONDS}s, concurrency ${CONCURRENCY}, a NEW conversationId every request.`);
  console.log(`  TTL ${process.env.SECURITY_CONVERSATION_TTL_MS || '900000'} ms, ` +
    `sweep ${process.env.FALLBACK_SWEEP_MS || '60000'} ms, cap 10000 keys.\n`);
  console.log(`  ${'elapsed'.padStart(8)} ${'requests'.padStart(9)} ${'store'.padStart(7)}` +
    ` ${'evicted'.padStart(8)} ${'heap MB'.padStart(8)}`);

  let sent = 0;
  let stop = false;
  let worstStore = 0;
  const samples = [];

  const fire = async (i) => {
    const res = await fetch(url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${token}`,
        // The attack: a fresh conversation every time, so nothing is ever read
        // back and lazy expiry never fires.
        'x-conversation-id': `soak-${i}-${Math.random().toString(36).slice(2)}`
      },
      body: JSON.stringify({
        prompt: `Summarise the reconciliation for request ${i}.`,
        provider: 'mock',
        options: { noCache: true }
      })
    });
    await res.text();
    return res.status;
  };

  const started = Date.now();
  const sampler = setInterval(() => {
    const elapsed = (Date.now() - started) / 1000;
    const heap = process.memoryUsage().heapUsed / 1048576;
    worstStore = Math.max(worstStore, redis.store.size);
    samples.push({ elapsed, heap, store: redis.store.size, sent });
    console.log(
      `  ${elapsed.toFixed(0).padStart(7)}s ${String(sent).padStart(9)}` +
        ` ${String(redis.store.size).padStart(7)} ${String(redis.evictions).padStart(8)}` +
        ` ${heap.toFixed(1).padStart(8)}`
    );
  }, 5000);

  setTimeout(() => { stop = true; }, SECONDS * 1000);

  await Promise.all(
    Array.from({ length: CONCURRENCY }, async () => {
      while (!stop) {
        try { await fire(sent++); } catch { /* the server is closing */ }
      }
    })
  );

  clearInterval(sampler);
  server.close();

  // Did it hold, and did it plateau? Compare the second half with the first:
  // a leak grows across both, a bounded store does not.
  const half = Math.floor(samples.length / 2);
  const firstHalf = samples.slice(0, half);
  const secondHalf = samples.slice(half);
  const mean = (xs, k) => xs.reduce((a, b) => a + b[k], 0) / (xs.length || 1);

  console.log('\n  RESULT');
  console.log(`    requests served                 ${sent}`);
  console.log(`    distinct conversations created  ${sent}  (one per request)`);
  console.log(`    largest the store ever got      ${worstStore}  (cap 10000)`);
  console.log(`    live keys evicted at the cap    ${redis.evictions}`);
  console.log(`    sweeps that found nothing are invisible here by design.`);
  console.log(`    heap, first half of the run     ${mean(firstHalf, 'heap').toFixed(1)} MB`);
  console.log(`    heap, second half               ${mean(secondHalf, 'heap').toFixed(1)} MB`);

  const bounded = worstStore <= 10000;
  const plateaued = mean(secondHalf, 'heap') < mean(firstHalf, 'heap') * 1.5;
  console.log();
  console.log(`    store stayed within the cap     ${bounded ? 'yes' : 'NO'}`);
  console.log(`    heap plateaued                  ${plateaued ? 'yes' : 'NO'}`);
  if (!bounded || !plateaued) {
    console.log('\n    Something is still growing. The point of the sweep and the cap');
    console.log('    was that this cannot happen.');
    process.exitCode = 1;
  }
  console.log();
}

main().catch((e) => { console.error(e); process.exit(1); });
