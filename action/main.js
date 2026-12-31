const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { spawn, execFileSync, execSync } = require('child_process');

function saveState(key, value) {
  const statePath = process.env.GITHUB_STATE;
  if (statePath) {
    fs.appendFileSync(statePath, `${key}=${value}\n`);
  } else {
    process.env[`STATE_${key}`] = value;
  }
}

/**
 * Verifies a prebuilt bl-agent binary against its adjacent .sha256 file.
 * When allowMissing is false (default), a missing .sha256 file is rejected
 * with reason "binary_checksum_missing".
 */
function verifyBinaryChecksum(binPath, shaPath, allowMissing = false) {
  if (!fs.existsSync(shaPath)) {
    if (allowMissing) {
      return { ok: true, checked: false, reason: 'binary_checksum_missing' };
    }
    return { ok: false, checked: false, reason: 'binary_checksum_missing' };
  }

  const raw = fs.readFileSync(shaPath, 'utf8').trim();
  const expected = (raw.split(/\s+/)[0] || '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(expected)) {
    return { ok: false, checked: true, reason: 'sha256_invalid_format' };
  }

  const actual = crypto.createHash('sha256').update(fs.readFileSync(binPath)).digest('hex');
  const expectedBuf = Buffer.from(expected, 'hex');
  const actualBuf = Buffer.from(actual, 'hex');
  if (expectedBuf.length !== actualBuf.length || !crypto.timingSafeEqual(expectedBuf, actualBuf)) {
    return {
      ok: false,
      checked: true,
      reason: `sha256_mismatch: expected ${expected.slice(0, 12)}, got ${actual.slice(0, 12)}`,
    };
  }
  return { ok: true, checked: true };
}

function createCanaryFiles(runDir) {
  const canaryDir = path.join(runDir, 'canary');
  fs.mkdirSync(canaryDir, { recursive: true, mode: 0o700 });
  const envCanary = path.join(canaryDir, '.env.bl_canary');
  const sshCanary = path.join(canaryDir, 'id_ed25519_bl_canary');
  fs.writeFileSync(envCanary, 'BUILDLENS_CANARY_TOKEN=fake_decoy_not_a_real_secret\n', { mode: 0o600 });
  fs.writeFileSync(sshCanary, 'BUILDLENS_CANARY_KEY_NOT_A_REAL_SSH_KEY\n', { mode: 0o600 });
  return [envCanary, sshCanary];
}

function resolveStepName(env = process.env) {
  if (!env.GITHUB_ACTION || env.GITHUB_ACTION === '__self') {
    return env.GITHUB_JOB || 'buildlens';
  }
  return env.GITHUB_ACTION;
}

function main() {
  console.log('BuildLens Agent initializing...');
  const actionPath = path.resolve(__dirname, '..');
  saveState('ACTION_PATH', actionPath);

  if (process.platform !== 'linux') {
    console.log('::warning::BuildLens currently requires Linux eBPF. Operating in fail-open mode.');
    saveState('FAIL_OPEN', 'true');
    saveState('FAIL_REASON', `unsupported_platform_${process.platform}`);
    return;
  }

  // Check kernel BTF
  if (!fs.existsSync('/sys/kernel/btf/vmlinux')) {
    console.log('::warning::Kernel BTF (/sys/kernel/btf/vmlinux) not found. Operating in fail-open mode.');
    saveState('FAIL_OPEN', 'true');
    saveState('FAIL_REASON', 'missing_kernel_btf');
    return;
  }

  const runId = process.env.GITHUB_RUN_ID || Date.now();
  const runDir = path.join('/tmp', `buildlens-${runId}`);
  fs.mkdirSync(runDir, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(runDir, 0o700);
  } catch (_) {}

  const eventsPath = path.join(runDir, 'events.jsonl');
  const statsPath = path.join(runDir, 'agent-stats.json');
  const readyPath = `${eventsPath}.ready`;
  const heartbeatPath = path.join(runDir, 'agent.heartbeat');
  const stepMarkerPath = path.join(runDir, 'current-step');
  fs.writeFileSync(stepMarkerPath, `${resolveStepName(process.env)}\n`, { mode: 0o600 });

  saveState('RUN_DIR', runDir);
  saveState('EVENTS_PATH', eventsPath);
  saveState('STATS_PATH', statsPath);
  saveState('HEARTBEAT_PATH', heartbeatPath);
  saveState('STEP_MARKER_PATH', stepMarkerPath);

  let canaryPaths = [];
  if (process.env.INPUT_CANARY === 'true') {
    canaryPaths = createCanaryFiles(runDir);
    saveState('CANARY_PATHS', canaryPaths.join(','));
  }

  // Locate binary: 1. pinned prebuilt binary, 2. workspace bin, 3. compile fallback
  const prebuiltBin = path.join(actionPath, 'action', 'bin', 'linux-amd64', 'bl-agent');
  const candidates = [
    prebuiltBin,
    path.join(actionPath, 'bin', 'bl-agent'),
    path.join(runDir, 'bl-agent'),
  ];

  let agentBin = candidates.find(c => fs.existsSync(c));
  const usedPrebuilt = (agentBin === prebuiltBin);

  if (usedPrebuilt) {
    const allowMissing = process.env['INPUT_DEV-UNSIGNED'] === 'true';
    const check = verifyBinaryChecksum(agentBin, `${agentBin}.sha256`, allowMissing);
    if (!check.ok) {
      console.log(`::warning::Prebuilt bl-agent checksum verification failed (${check.reason}). Operating in fail-open mode.`);
      saveState('FAIL_OPEN', 'true');
      saveState('FAIL_REASON', check.reason);
      return;
    }
    if (!check.checked) {
      console.log('::warning::Prebuilt bl-agent checksum file missing; continuing because dev-unsigned=true.');
    }
  }

  if (!agentBin) {
    agentBin = path.join(runDir, 'bl-agent');
    console.log('::warning::Prebuilt binary not found at action/bin/linux-amd64/bl-agent; falling back to development `go build` compilation...');
    try {
      execFileSync('go', ['build', '-o', agentBin, './cmd/bl-agent'], {
        cwd: actionPath,
        stdio: 'inherit',
      });
    } catch (err) {
      console.log(`::warning::Failed to compile bl-agent: ${err.message}. Operating in fail-open mode.`);
      saveState('FAIL_OPEN', 'true');
      saveState('FAIL_REASON', 'agent_build_failed');
      return;
    }
  }

  saveState('AGENT_BIN', agentBin);

  const debug = (process.env.INPUT_DEBUG === 'true');
  const recordArgs = [
    'record',
    '-out', eventsPath,
    '-stats-out', statsPath,
    '-step-marker', stepMarkerPath,
    '-heartbeat', heartbeatPath,
  ];
  if (canaryPaths.length > 0) {
    recordArgs.push('-canary-paths', canaryPaths.join(','));
  }
  if (debug) {
    recordArgs.push('-debug');
  }

  console.log(`Starting BuildLens agent daemon with sudo -n: ${agentBin}`);
  // Spawn in a new process group (detached: true sets new PGID equal to child.pid)
  const child = spawn('sudo', ['-n', agentBin, ...recordArgs], {
    detached: true,
    stdio: 'ignore',
  });

  child.unref();
  // Keep the PID as the primary shutdown handle. The post step may use the
  // process group only as a last-resort cleanup mechanism.
  saveState('AGENT_PID', child.pid.toString());
  saveState('AGENT_PGID', child.pid.toString());

  // Wait for probe readiness marker
  const start = Date.now();
  let isReady = false;
  while (Date.now() - start < 10000) {
    if (fs.existsSync(readyPath)) {
      isReady = true;
      break;
    }
    execSync('sleep 0.1');
  }

  if (isReady) {
    console.log('BuildLens agent attached and active. Monitoring CI build.');
  } else {
    console.log('::warning::BuildLens agent did not signal readiness in 10s. Continuing in fail-open mode.');
    saveState('FAIL_OPEN', 'true');
    saveState('FAIL_REASON', 'probe_readiness_timeout');
  }
}

if (require.main === module) {
  try {
    main();
  } catch (e) {
    console.log(`::warning::BuildLens initialization error: ${e.message}. Failing open.`);
    saveState('FAIL_OPEN', 'true');
    saveState('FAIL_REASON', e.message);
  }
}

module.exports = { verifyBinaryChecksum, createCanaryFiles, resolveStepName, main };
