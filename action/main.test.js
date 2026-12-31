const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { verifyBinaryChecksum, createCanaryFiles, resolveStepName } = require('./main');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'buildlens-main-test-'));
try {
  const binPath = path.join(dir, 'bl-agent');
  const shaPath = `${binPath}.sha256`;
  const payload = Buffer.from('fake-elf-binary-payload');
  fs.writeFileSync(binPath, payload);

  // 1. Missing .sha256 MUST fail closed by default (fail-open degraded reason)
  let res = verifyBinaryChecksum(binPath, shaPath);
  assert.strictEqual(res.ok, false);
  assert.strictEqual(res.checked, false);
  assert.strictEqual(res.reason, 'binary_checksum_missing');

  // 2. Missing .sha256 succeeds only when allowMissing is true (dev-unsigned)
  res = verifyBinaryChecksum(binPath, shaPath, true);
  assert.strictEqual(res.ok, true);
  assert.strictEqual(res.checked, false);
  assert.strictEqual(res.reason, 'binary_checksum_missing');

  // 3. Valid .sha256 passes
  const goodDigest = crypto.createHash('sha256').update(payload).digest('hex');
  fs.writeFileSync(shaPath, `${goodDigest}  bl-agent\n`);
  res = verifyBinaryChecksum(binPath, shaPath);
  assert.strictEqual(res.ok, true);
  assert.strictEqual(res.checked, true);

  // 4. Tampered binary fails verification even when allowMissing is true
  fs.writeFileSync(binPath, Buffer.from('tampered-binary'));
  res = verifyBinaryChecksum(binPath, shaPath, true);
  assert.strictEqual(res.ok, false);
  assert.strictEqual(res.checked, true);
  assert.match(res.reason, /^sha256_mismatch/);

  // 5. Canary files stay strictly inside runDir/canary/
  const canaries = createCanaryFiles(dir);
  assert.strictEqual(canaries.length, 2);
  for (const c of canaries) {
    assert.ok(c.startsWith(path.join(dir, 'canary')), `canary escaped runDir: ${c}`);
    assert.ok(fs.existsSync(c));
    assert.match(fs.readFileSync(c, 'utf8'), /CANARY/);
  }

  // 6. Step marker resolves GitHub's __self sentinel cleanly
  assert.strictEqual(resolveStepName({ GITHUB_ACTION: '__self', GITHUB_JOB: 'buildlens' }), 'buildlens');
  assert.strictEqual(resolveStepName({ GITHUB_ACTION: '__self' }), 'buildlens');
  assert.strictEqual(resolveStepName({}), 'buildlens');
  assert.strictEqual(resolveStepName({ GITHUB_ACTION: 'npm-ci', GITHUB_JOB: 'build' }), 'npm-ci');
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}
