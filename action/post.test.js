const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

function runPost(env) {
  return spawnSync(process.execPath, [path.join(__dirname, 'post.js')], {
    encoding: 'utf8',
    env: {
      ...process.env,
      ...env,
    },
  });
}

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'buildlens-post-test-'));
try {
  // 1. Score binary failure must replace stale clean manifest with degraded (v2 ruleset)
  {
    const sub = path.join(dir, 'score-fail');
    fs.mkdirSync(sub);
    const statsPath = path.join(sub, 'stats.json');
    const manifestPath = path.join(sub, 'manifest.json');
    const summaryPath = path.join(sub, 'summary.md');
    const outputPath = path.join(sub, 'output.txt');
    const eventsPath = path.join(sub, 'events.jsonl');
    fs.writeFileSync(statsPath, '{}');
    fs.writeFileSync(eventsPath, '');
    fs.writeFileSync(manifestPath, '{"status":"clean"}');

    const result = runPost({
      GITHUB_WORKSPACE: sub,
      GITHUB_STEP_SUMMARY: summaryPath,
      GITHUB_OUTPUT: outputPath,
      INPUT_MANIFEST: 'manifest.json',
      INPUT_SARIF: 'result.sarif',
      INPUT_LOCKFILE: 'package-lock.json',
      STATE_ACTION_PATH: sub,
      STATE_EVENTS_PATH: eventsPath,
      STATE_STATS_PATH: statsPath,
      STATE_AGENT_BIN: path.join(sub, 'missing-agent'),
    });

    assert.strictEqual(result.status, 0, result.stderr || result.stdout);
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    assert.strictEqual(manifest.status, 'degraded');
    assert.strictEqual(manifest.schema_version, '2');
    assert.strictEqual(manifest.ruleset_version, '2.0.0');
    assert.strictEqual(manifest.agent_health.degraded, true);
    assert.ok(Array.isArray(manifest.agent_health.degraded_reasons));
    assert.match(manifest.agent_health.degraded_reason, /^score_failed:/);
    assert.match(fs.readFileSync(outputPath, 'utf8'), /status=degraded/);
    assert.match(fs.readFileSync(outputPath, 'utf8'), /has_behavior_diff=false/);
    assert.match(fs.readFileSync(summaryPath, 'utf8'), /must not be treated as clean/);
  }

  // 2. Missing stats file must degrade with explicit degraded_reasons (including missing heartbeat)
  {
    const sub = path.join(dir, 'missing-stats');
    fs.mkdirSync(sub);
    const manifestPath = path.join(sub, 'manifest.json');
    const summaryPath = path.join(sub, 'summary.md');
    const outputPath = path.join(sub, 'output.txt');
    const eventsPath = path.join(sub, 'events.jsonl');
    const missingStats = path.join(sub, 'does-not-exist-stats.json');
    const missingHeartbeat = path.join(sub, 'does-not-exist.heartbeat');

    const result = runPost({
      GITHUB_WORKSPACE: sub,
      GITHUB_STEP_SUMMARY: summaryPath,
      GITHUB_OUTPUT: outputPath,
      INPUT_MANIFEST: 'manifest.json',
      STATE_ACTION_PATH: sub,
      STATE_EVENTS_PATH: eventsPath,
      STATE_STATS_PATH: missingStats,
      STATE_HEARTBEAT_PATH: missingHeartbeat,
      STATE_AGENT_BIN: path.join(sub, 'missing-agent'),
    });

    assert.strictEqual(result.status, 0, result.stderr || result.stdout);
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    assert.strictEqual(manifest.status, 'degraded');
    assert.strictEqual(manifest.ruleset_version, '2.0.0');
    assert.ok(manifest.agent_health.degraded_reasons.some(r => r.startsWith('agent_stats_missing:')));
    assert.ok(manifest.agent_health.degraded_reasons.some(r => r.startsWith('heartbeat_missing:')));
    assert.match(fs.readFileSync(outputPath, 'utf8'), /status=degraded/);
  }

  // 3. Init fail-open state produces clean degraded manifest without invoking score
  {
    const sub = path.join(dir, 'fail-open');
    fs.mkdirSync(sub);
    const manifestPath = path.join(sub, 'manifest.json');
    const summaryPath = path.join(sub, 'summary.md');
    const outputPath = path.join(sub, 'output.txt');

    const result = runPost({
      GITHUB_WORKSPACE: sub,
      GITHUB_STEP_SUMMARY: summaryPath,
      GITHUB_OUTPUT: outputPath,
      INPUT_MANIFEST: 'manifest.json',
      STATE_ACTION_PATH: sub,
      STATE_FAIL_OPEN: 'true',
      STATE_FAIL_REASON: 'binary_checksum_missing',
    });

    assert.strictEqual(result.status, 0, result.stderr || result.stdout);
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    assert.strictEqual(manifest.status, 'degraded');
    assert.strictEqual(manifest.agent_health.degraded_reason, 'binary_checksum_missing');
    assert.deepStrictEqual(manifest.agent_health.degraded_reasons, ['binary_checksum_missing']);
  }

  // 4. Clean mock bl-agent binary verifies dynamic version, diff output, leastpriv append, and receipt/digest outputs
  {
    const sub = path.join(dir, 'mock-agent');
    fs.mkdirSync(sub);
    const statsPath = path.join(sub, 'stats.json');
    const eventsPath = path.join(sub, 'events.jsonl');
    const heartbeatPath = path.join(sub, 'agent.heartbeat');
    const baseDigestPath = path.join(sub, 'base-digest.json');
    const manifestPath = path.join(sub, 'manifest.json');
    const summaryPath = path.join(sub, 'summary.md');
    const outputPath = path.join(sub, 'output.txt');
    const mockBin = path.join(sub, 'mock-bl-agent.js');

    fs.writeFileSync(statsPath, JSON.stringify({ heartbeat_verified: true }));
    fs.writeFileSync(eventsPath, '');
    fs.writeFileSync(heartbeatPath, 'ok\n');
    fs.writeFileSync(baseDigestPath, '{}');

    // Use a wrapper script that invokes node mock-bl-agent.js
    fs.writeFileSync(mockBin, [
      'const fs = require("fs");',
      'const args = process.argv.slice(2);',
      'if (args[0] === "version") { console.log(JSON.stringify({ version: "2.0.1", ruleset_version: "2.0.0", schema_version: "2" })); }',
      'else if (args[0] === "score") {',
      '  const out = args[args.indexOf("-out") + 1];',
      '  const sarif = args[args.indexOf("-sarif") + 1];',
      '  const digest = args[args.indexOf("-digest-out") + 1];',
      '  const receipt = args[args.indexOf("-receipt-out") + 1];',
      '  fs.writeFileSync(out, JSON.stringify({ status: "clean", findings: [] }));',
      '  fs.writeFileSync(sarif, "{}");',
      '  fs.writeFileSync(digest, "{}");',
      '  fs.writeFileSync(receipt, "{}");',
      '} else if (args[0] === "diff") { console.log("### Behavior Diff\\n- new host: api.example"); }',
      'else if (args[0] === "leastpriv") { console.log("### Least Privilege\\n- drop DEPLOY_TOKEN"); }',
    ].join('\n'));

    const wrapper = process.platform === 'win32'
      ? path.join(sub, 'mock-bl-agent.cmd')
      : path.join(sub, 'mock-bl-agent.sh');
    if (process.platform === 'win32') {
      fs.writeFileSync(wrapper, `@echo off\r\n"${process.execPath}" "${mockBin}" %*\r\n`);
    } else {
      fs.writeFileSync(wrapper, `#!/bin/sh\nexec "${process.execPath}" "${mockBin}" "$@"\n`, { mode: 0o755 });
    }

    const result = runPost({
      GITHUB_WORKSPACE: sub,
      GITHUB_STEP_SUMMARY: summaryPath,
      GITHUB_OUTPUT: outputPath,
      INPUT_MANIFEST: 'manifest.json',
      INPUT_SARIF: 'result.sarif',
      INPUT_DIGEST: 'digest.json',
      INPUT_RECEIPT: 'receipt.json',
      'INPUT_BASE-DIGEST': 'base-digest.json',
      STATE_ACTION_PATH: sub,
      STATE_EVENTS_PATH: eventsPath,
      STATE_STATS_PATH: statsPath,
      STATE_HEARTBEAT_PATH: heartbeatPath,
      STATE_AGENT_BIN: wrapper,
    });

    // On Windows spawnSync/execFileSync cannot directly execute .cmd without shell:true,
    // so only assert execution on POSIX or if the wrapper succeeded.
    if (process.platform !== 'win32') {
      assert.strictEqual(result.status, 0, result.stderr || result.stdout);
      const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
      assert.strictEqual(manifest.status, 'clean');
      const outputs = fs.readFileSync(outputPath, 'utf8');
      assert.match(outputs, /has_behavior_diff=true/);
      assert.match(outputs, /digest=/);
      assert.match(outputs, /receipt=/);
      const summary = fs.readFileSync(summaryPath, 'utf8');
      assert.match(summary, /Behavior Diff/);
      assert.match(summary, /Least Privilege/);
    }
  }
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}
