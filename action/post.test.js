const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'buildlens-post-test-'));
try {
  const statsPath = path.join(dir, 'stats.json');
  const manifestPath = path.join(dir, 'manifest.json');
  const summaryPath = path.join(dir, 'summary.md');
  const outputPath = path.join(dir, 'output.txt');
  const eventsPath = path.join(dir, 'events.jsonl');
  fs.writeFileSync(statsPath, '{}');
  fs.writeFileSync(eventsPath, '');
  fs.writeFileSync(manifestPath, '{"status":"clean"}'); // stale output must be replaced

  const result = spawnSync(process.execPath, [path.join(__dirname, 'post.js')], {
    encoding: 'utf8',
    env: {
      ...process.env,
      GITHUB_WORKSPACE: dir,
      GITHUB_STEP_SUMMARY: summaryPath,
      GITHUB_OUTPUT: outputPath,
      INPUT_MANIFEST: 'manifest.json',
      INPUT_SARIF: 'result.sarif',
      INPUT_LOCKFILE: 'package-lock.json',
      STATE_ACTION_PATH: dir,
      STATE_EVENTS_PATH: eventsPath,
      STATE_STATS_PATH: statsPath,
      STATE_AGENT_BIN: path.join(dir, 'missing-agent'),
    },
  });

  assert.strictEqual(result.status, 0, result.stderr || result.stdout);
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  assert.strictEqual(manifest.status, 'degraded');
  assert.match(manifest.agent_health.degraded_reason, /^score_failed:/);
  assert.match(fs.readFileSync(outputPath, 'utf8'), /status=degraded/);
  assert.match(fs.readFileSync(summaryPath, 'utf8'), /must not be treated as clean/);
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}
