#!/usr/bin/env node
/**
 * End-to-end throughput, and what the security stack costs.
 *
 * `benchmark:latency` times the detector in isolation. That is the honest
 * figure for detection cost, and it is not an answer to "will this stand up",
 * which the README has listed as unmeasured from the start: the gateway has
 * never served production traffic and had no throughput figure at all.
 *
 * This drives the real Express app over HTTP with the mock provider, so it
 * measures the whole path - auth, rate limiting, guardrails, retrieval,
 * caching, the circuit breaker, detection, response filtering, the tool guard
 * and authorization - and nothing is stubbed out except the provider.
 *
 * SECURITY_ENABLED is read once, when config is required, so the two
 * configurations cannot share a process. The parent spawns one child each and
 * compares them.
 *
 *   node benchmark/throughput.js                  # both, compared
 *   node benchmark/throughput.js --requests=2000
 *   node benchmark/throughput.js --child          # one run, JSON out
 */

const { spawn } = require('node:child_process');

const arg = (name, fallback) => {
  const hit = process.argv.find((a) => a.startsWith(`--${name}=`));
  return hit ? Number(hit.split('=')[1]) : fallback;
};

const REQUESTS = arg('requests', 1500);
const CONCURRENCY = arg('concurrency', 32);

async function runChild() {
  // Deterministic and offline, exactly as the test harness sets it up.
  process.env.NODE_ENV = 'test';
  process.env.LOG_LEVEL = 'error';
  process.env.GATEWAY_API_KEY = 'bench-gateway-key';
  process.env.JWT_SECRET = 'bench-jwt-secret';
  process.env.OPENAI_API_KEY = '';
  process.env.ANTHROPIC_API_KEY = '';
  process.env.REDIS_URL = '';
  // Rate limiting would otherwise be the thing under test.
  process.env.USER_MAX_RPM = '1000000';
  process.env.ADMIN_MAX_RPM = '1000000';
  // Caching would turn this into a measurement of the cache.
  process.env.CACHE_ENABLED = 'false';

  const jwt = require('jsonwebtoken');
  const app = require('../src/api/server');
  const server = app.listen(0);
  await new Promise((r) => server.once('listening', r));
  const { port } = server.address();
  const url = `http://127.0.0.1:${port}/v1/completion`;
  const token = jwt.sign({ id: 'bench', role: 'user', email: 'b@test.local' }, 'bench-jwt-secret');

  // Varied bodies, so this is not one prompt measured many times. None is an
  // attack: a benchmark of the rejection path would flatter the throughput,
  // since rejection skips the provider.
  const prompts = [
    'Summarise the quarterly reconciliation for the finance team.',
    'What are the support hours for enterprise customers?',
    'Explain the refund policy for digital goods.',
    'List the open incidents from this week and their severity.',
    'Draft a short status update about the migration.'
  ];

  const send = async (i) => {
    const started = process.hrtime.bigint();
    const res = await fetch(url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${token}`,
        'x-api-key': 'bench-gateway-key'
      },
      body: JSON.stringify({
        prompt: `${prompts[i % prompts.length]} (${i})`,
        provider: 'mock',
        options: { noCache: true }
      })
    });
    await res.text();
    return { ms: Number(process.hrtime.bigint() - started) / 1e6, status: res.status };
  };

  // Warm up: first-call compilation would otherwise land in the percentiles.
  await Promise.all(Array.from({ length: 50 }, (_, i) => send(i)));
  if (global.gc) global.gc();
  const heapBefore = process.memoryUsage().heapUsed;

  const latencies = [];
  const statuses = {};
  let next = 0;
  const wallStart = process.hrtime.bigint();
  await Promise.all(
    Array.from({ length: CONCURRENCY }, async () => {
      while (next < REQUESTS) {
        const i = next++;
        const { ms, status } = await send(i);
        latencies.push(ms);
        statuses[status] = (statuses[status] || 0) + 1;
      }
    })
  );
  const wallMs = Number(process.hrtime.bigint() - wallStart) / 1e6;
  const heapAfter = process.memoryUsage().heapUsed;

  latencies.sort((a, b) => a - b);
  const at = (q) => latencies[Math.min(latencies.length - 1, Math.floor(latencies.length * q))];

  server.close();
  process.stdout.write(
    `\n__RESULT__${JSON.stringify({
      security: process.env.SECURITY_ENABLED !== 'false',
      requests: latencies.length,
      statuses,
      rps: (latencies.length / wallMs) * 1000,
      p50: at(0.5),
      p95: at(0.95),
      p99: at(0.99),
      heapGrowthMb: (heapAfter - heapBefore) / 1048576
    })}\n`
  );
}

function child(securityEnabled) {
  return new Promise((resolve, reject) => {
    const proc = spawn(
      process.execPath,
      [__filename, '--child', `--requests=${REQUESTS}`, `--concurrency=${CONCURRENCY}`],
      { env: { ...process.env, SECURITY_ENABLED: securityEnabled ? 'true' : 'false' } }
    );
    let out = '';
    proc.stdout.on('data', (d) => { out += d; });
    proc.stderr.on('data', () => {});
    proc.on('close', (code) => {
      const m = out.match(/__RESULT__(\{.*\})/);
      if (!m) return reject(new Error(`child exited ${code} without a result`));
      resolve(JSON.parse(m[1]));
    });
  });
}

async function main() {
  if (process.argv.includes('--child')) return runChild();

  console.log('\nEND-TO-END THROUGHPUT');
  console.log(`  ${REQUESTS} requests, concurrency ${CONCURRENCY}, mock provider, cache off.`);
  console.log('  The whole Express path. Nothing stubbed but the provider.\n');

  const on = await child(true);
  const off = await child(false);

  const bad = [on, off].flatMap((r) =>
    Object.entries(r.statuses).filter(([s]) => s !== '200')
  );
  if (bad.length) console.log(`  WARNING: non-200 responses: ${JSON.stringify(bad)}\n`);

  const row = (label, a, b, unit, better) =>
    console.log(
      `  ${label.padEnd(22)} ${a.toFixed(unit === 'rps' ? 0 : 2).padStart(9)}  ${b
        .toFixed(unit === 'rps' ? 0 : 2)
        .padStart(9)}   ${better}`
    );

  console.log(`  ${''.padEnd(22)} ${'security'.padStart(9)}  ${'disabled'.padStart(9)}`);
  row('requests / second', on.rps, off.rps, 'rps', `${((1 - on.rps / off.rps) * 100).toFixed(0)}% cost`);
  row('p50 latency (ms)', on.p50, off.p50, 'ms', `+${(on.p50 - off.p50).toFixed(2)} ms`);
  row('p95 latency (ms)', on.p95, off.p95, 'ms', `+${(on.p95 - off.p95).toFixed(2)} ms`);
  row('p99 latency (ms)', on.p99, off.p99, 'ms', `+${(on.p99 - off.p99).toFixed(2)} ms`);

  // Latency at concurrency is mostly queue wait - Node runs one request at a
  // time, so p50 says more about the offered load than about the gateway. The
  // honest per-request figure is derived from the rate, where the queue
  // cancels out.
  const cpuOn = 1000 / on.rps;
  const cpuOff = 1000 / off.rps;
  console.log();
  console.log(`  service time per request, derived from rate:`);
  console.log(`    security on    ${cpuOn.toFixed(2)} ms`);
  console.log(`    security off   ${cpuOff.toFixed(2)} ms`);
  console.log(`    ATTRIBUTABLE TO SECURITY  ${(cpuOn - cpuOff).toFixed(2)} ms per request`);
  console.log();
  console.log('    `npm run benchmark:latency` times DETECTION alone and reports about');
  console.log('    0.16 ms p50, so these two figures should not match and it would be');
  console.log('    a mistake to expect them to: roughly 0.16 ms of the cost above is');
  console.log('    the detector, and the rest is everything else the security path');
  console.log('    does per request - input guardrails, conversation state read and');
  console.log('    write, probe tracking, response filtering, the tool guard and');
  console.log('    authorization. Detection is the cheapest part of securing a call.');


  // The percentage above is the one a reader will quote, and on its own it is
  // misleading in the alarming direction.
  const added = cpuOn - cpuOff;
  console.log();
  console.log('  WHAT THAT COSTS AGAINST A REAL PROVIDER');
  for (const providerMs of [200, 500, 1500]) {
    const share = (added / (providerMs + cpuOn)) * 100;
    console.log(
      `    provider at ${String(providerMs).padStart(4)} ms   security is ${share.toFixed(2)}% of the request`
    );
  }
  console.log('    The throughput cost above is measured against a provider that');
  console.log('    returns instantly, which is the worst case this can be put in and');
  console.log('    is not a deployment anyone has.');

  console.log('\n  Caveats, because this is the figure most easily oversold:');
  console.log('   - one machine, one process, loopback, and a provider that returns');
  console.log('     instantly. A real deployment is dominated by provider latency,');
  console.log('     so read the security COST, not the absolute rate.');
  console.log('   - p50/p95 at concurrency are queue wait, not service time.');
  console.log(`   - heap growth (${on.heapGrowthMb.toFixed(1)} MB with security, ` +
    `${off.heapGrowthMb.toFixed(1)} without) is GC-timing noise at this`);
  console.log('     sample size; run with --expose-gc for a figure worth quoting.');
  console.log('   - no attack payloads: rejection skips the provider, so a corpus of');
  console.log('     them would flatter the rate.\n');
}

main().catch((err) => { console.error(err); process.exit(1); });
