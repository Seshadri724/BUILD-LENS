const fs = require('fs');
const path = require('path');
const { execFileSync, execSync } = require('child_process');

function getState(key) {
  return process.env[`STATE_${key}`] || '';
}

function setOutput(key, value) {
  const outputPath = process.env.GITHUB_OUTPUT;
  if (outputPath) {
    fs.appendFileSync(outputPath, `${key}=${value}\n`);
  }
}

function appendStepSummary(markdown) {
  const summaryPath = process.env.GITHUB_STEP_SUMMARY;
  if (summaryPath) {
    fs.appendFileSync(summaryPath, markdown);
  }
}

function resolveRulesetVersion(scoreBin) {
  try {
    if (scoreBin && fs.existsSync(scoreBin)) {
      const out = execFileSync(scoreBin, ['version', '-json'], {
        encoding: 'utf8',
        timeout: 3000,
        stdio: ['ignore', 'pipe', 'ignore'],
      });
      const parsed = JSON.parse(out);
      if (parsed && parsed.ruleset_version) {
        return {
          schema_version: String(parsed.schema_version || '2'),
          ruleset_version: String(parsed.ruleset_version),
        };
      }
    }
  } catch (_) {}
  return { schema_version: '2', ruleset_version: '2.0.0' };
}

function writeDegraded(manifestOut, reasons, scoreBin) {
  const list = Array.isArray(reasons) ? reasons.filter(Boolean) : [String(reasons || 'unknown')];
  if (list.length === 0) {
    list.push('unknown');
  }
  const combined = list.join('; ');
  const versions = resolveRulesetVersion(scoreBin);
  const manifest = {
    schema_version: versions.schema_version,
    ruleset_version: versions.ruleset_version,
    status: 'degraded',
    agent_health: {
      degraded: true,
      degraded_reason: combined,
      degraded_reasons: list,
      heartbeat_verified: false,
    },
    findings: [],
  };
  fs.writeFileSync(manifestOut, JSON.stringify(manifest, null, 2) + '\n', { mode: 0o600 });
  setOutput('manifest', manifestOut);
  setOutput('status', 'degraded');
  setOutput('findings_count', '0');
  setOutput('has_behavior_diff', 'false');
  appendStepSummary(
    `### ⚠️ BuildLens Runtime: DEGRADED\n\n` +
    '**Reason:** `' + combined + '`\n\n' +
    `> BuildLens could not produce a complete scored result. The build continued, but this run must not be treated as clean.\n`
  );
}

function resolveWorkspacePath(workspace, raw, fallback) {
  const val = raw || fallback;
  return path.isAbsolute(val) ? val : path.join(workspace, val);
}

async function post() {
  console.log('BuildLens Agent post-processing...');

  const actionPath = getState('ACTION_PATH') || path.resolve(__dirname, '..');
  const runDir = getState('RUN_DIR') || '/tmp';
  const eventsPath = getState('EVENTS_PATH');
  const statsPath = getState('STATS_PATH');
  const heartbeatPath = getState('HEARTBEAT_PATH');
  const canaryPaths = getState('CANARY_PATHS');
  const agentPid = getState('AGENT_PID') || getState('AGENT_PGID');
  const agentBin = getState('AGENT_BIN');
  const failOpen = getState('FAIL_OPEN');
  const failReason = getState('FAIL_REASON');

  const workspace = process.env.GITHUB_WORKSPACE || process.cwd();
  const manifestOut = resolveWorkspacePath(workspace, process.env.INPUT_MANIFEST, 'buildlens-manifest.json');
  const sarifOut = resolveWorkspacePath(workspace, process.env.INPUT_SARIF, 'buildlens.sarif');
  const digestOut = resolveWorkspacePath(workspace, process.env.INPUT_DIGEST, 'buildlens-digest.json');
  const receiptOut = resolveWorkspacePath(workspace, process.env.INPUT_RECEIPT, 'buildlens-receipt.json');
  const lockfilePath = resolveWorkspacePath(workspace, process.env.INPUT_LOCKFILE, 'package-lock.json');
  const scoreBin = agentBin || path.join(actionPath, 'bin', 'bl-agent');

  // Ask the recorded agent process to shut down cleanly. Sending SIGINT to the
  // entire process group first is unsafe on hosted runners: depending on how
  // sudo/detached process groups are created, the group can include the step
  // shell and terminate this post action with exit code 130.
  const validAgentPid = /^\d+$/.test(agentPid) && Number(agentPid) > 0;
  if (agentPid && !validAgentPid) {
    console.log('::warning::BuildLens agent state contained an invalid PID; skipping shutdown signal.');
  }
  if (validAgentPid) {
    console.log(`Stopping BuildLens agent (PID ${agentPid})...`);
    try {
      execFileSync('sudo', ['-n', 'kill', '-SIGINT', '--', agentPid], { stdio: 'ignore' });
    } catch (e) {
      try {
        execFileSync('kill', ['-SIGINT', '--', agentPid], { stdio: 'ignore' });
      } catch (_) {}
    }

    // Wait for clean shutdown marker (.done)
    if (eventsPath) {
      const donePath = `${eventsPath}.done`;
      const waitStart = Date.now();
      while (Date.now() - waitStart < 5000) {
        if (fs.existsSync(donePath)) {
          console.log('BuildLens agent confirmed clean shutdown.');
          break;
        }
        execSync('sleep 0.1');
      }

      if (!fs.existsSync(donePath)) {
        console.log(`Agent did not write ${donePath}; terminating stale agent ${agentPid}.`);
        try {
          execFileSync('sudo', ['-n', 'kill', '-TERM', '--', agentPid], { stdio: 'ignore' });
        } catch (_) {}
      }
    }
  }

  // If failed open during initialization
  if (failOpen === 'true') {
    console.log(`BuildLens operated in fail-open mode: ${failReason}`);
    const untrustedBin = /^(sha256_|binary_checksum_missing)/.test(failReason || '');
    writeDegraded(manifestOut, failReason || 'unsupported_environment', untrustedBin ? '' : scoreBin);
    return;
  }

  // Missing stats must cause degradation; an unmonitored or dropped stream must not report clean
  if (!statsPath || !fs.existsSync(statsPath)) {
    console.log('::warning::BuildLens agent stats file missing; marking run degraded');
    const reasons = ['agent_stats_missing: stats file not written by agent'];
    if (heartbeatPath && !fs.existsSync(heartbeatPath)) {
      reasons.push('heartbeat_missing: agent heartbeat file not found');
    }
    writeDegraded(manifestOut, reasons, scoreBin);
    return;
  }

  let statsObj = null;
  try {
    statsObj = JSON.parse(fs.readFileSync(statsPath, 'utf8'));
  } catch (err) {
    console.log(`::warning::BuildLens agent stats file invalid: ${err.message}`);
    writeDegraded(manifestOut, `agent_stats_invalid: ${err.message}`, scoreBin);
    return;
  }

  // Score recorded events using bl-agent score
  console.log(`Scoring runtime events from ${eventsPath}...`);

  const mode = (process.env.INPUT_MODE || 'observe').toLowerCase();
  if (mode !== 'observe' && mode !== 'audit') {
    console.log(`::warning::Unknown BuildLens mode '${process.env.INPUT_MODE}', treating as observe.`);
  }

  const allowHosts = (process.env['INPUT_ALLOW-HOSTS'] || '').replace(/"/g, '');
  const summaryDetail = process.env['INPUT_SUMMARY-DETAIL'] || '';
  const otlpEndpoint = process.env['INPUT_OTLP-ENDPOINT'] || '';
  const scoreArgs = [
    'score',
    '-in', eventsPath,
    '-stats', statsPath,
    '-out', manifestOut,
    '-sarif', sarifOut,
    '-digest-out', digestOut,
    '-receipt-out', receiptOut,
    '-lockfile', lockfilePath,
    '-allow-hosts', allowHosts,
  ];
  if (canaryPaths) {
    scoreArgs.push('-canary-paths', canaryPaths);
  }
  if (summaryDetail) {
    scoreArgs.push('-summary-detail', summaryDetail);
  }
  if (otlpEndpoint) {
    scoreArgs.push('-otlp-endpoint', otlpEndpoint);
  }
  const expectHeartbeat = Boolean(heartbeatPath);
  if (expectHeartbeat) {
    scoreArgs.push('-expect-heartbeat');
  }

  let manifest = null;
  try {
    execFileSync(scoreBin, scoreArgs, { stdio: 'inherit' });

    if (fs.existsSync(manifestOut)) {
      manifest = JSON.parse(fs.readFileSync(manifestOut, 'utf8'));
      // Guard against missing heartbeat file even if stats were stale.
      if (heartbeatPath && !fs.existsSync(heartbeatPath)) {
        manifest.status = 'degraded';
        manifest.agent_health = manifest.agent_health || {};
        manifest.agent_health.degraded = true;
        manifest.agent_health.heartbeat_verified = false;
        const reasons = Array.isArray(manifest.agent_health.degraded_reasons)
          ? manifest.agent_health.degraded_reasons
          : [];
        if (!reasons.some(r => String(r).startsWith('heartbeat_missing'))) {
          reasons.push('heartbeat_missing: agent heartbeat file not found');
        }
        manifest.agent_health.degraded_reasons = reasons;
        manifest.agent_health.degraded_reason = reasons.join('; ');
        fs.writeFileSync(manifestOut, JSON.stringify(manifest, null, 2) + '\n', { mode: 0o600 });
      }
      setOutput('manifest', manifestOut);
      setOutput('sarif', sarifOut);
      if (fs.existsSync(digestOut)) {
        setOutput('digest', digestOut);
      }
      if (fs.existsSync(receiptOut)) {
        setOutput('receipt', receiptOut);
      }
      setOutput('status', manifest.status || 'clean');
      setOutput('findings_count', (manifest.findings ? manifest.findings.length : 0).toString());
    }
  } catch (err) {
    console.log(`::warning::Scoring encountered an error: ${err.message}`);
    const reasons = [`score_failed: ${err.message}`];
    if (statsObj && statsObj.heartbeat_verified === false && expectHeartbeat) {
      reasons.push('heartbeat_missing: agent heartbeat was not verified');
    }
    writeDegraded(manifestOut, reasons, scoreBin);
    return;
  }

  // Optional behavior diff against base branch digest (silent when empty)
  let hasBehaviorDiff = false;
  const baseDigestInput = process.env['INPUT_BASE-DIGEST'] || '';
  if (baseDigestInput && fs.existsSync(digestOut)) {
    const baseDigestPath = resolveWorkspacePath(workspace, baseDigestInput, '');
    if (fs.existsSync(baseDigestPath)) {
      try {
        const diffMd = execFileSync(scoreBin, [
          'diff', '-base', baseDigestPath, '-head', digestOut, '-format', 'markdown',
        ], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
        if (diffMd && diffMd.trim()) {
          hasBehaviorDiff = true;
          appendStepSummary('\n' + diffMd.trim() + '\n');
        }
      } catch (err) {
        console.log(`::warning::BuildLens behavior diff failed (fail-open): ${err.message}`);
      }
    }
  }
  setOutput('has_behavior_diff', hasBehaviorDiff ? 'true' : 'false');

  // Optional least-privilege recommendations (fail-open)
  if (fs.existsSync(manifestOut)) {
    try {
      const lpMd = execFileSync(scoreBin, [
        'leastpriv', '-manifest', manifestOut,
      ], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
      if (lpMd && lpMd.trim()) {
        appendStepSummary('\n' + lpMd.trim() + '\n');
      }
    } catch (err) {
      console.log(`::warning::BuildLens leastpriv analysis failed (fail-open): ${err.message}`);
    }
  }

  // Audit mode appends this run's egress observations (host, package, counts
  // only — never argv or paths) to a workspace ledger.
  if (mode === 'audit' && manifest && manifest.status === 'clean' && eventsPath && fs.existsSync(eventsPath)) {
    try {
      const ledgerDir = path.join(workspace, '.buildlens');
      fs.mkdirSync(ledgerDir, { recursive: true });
      const tmpObs = path.join(runDir, 'observed.jsonl');
      execFileSync(scoreBin, [
        'policy', '-in', eventsPath, '-format', 'jsonl', '-out', tmpObs,
        '-lockfile', lockfilePath,
      ], { stdio: 'ignore' });
      const lines = fs.existsSync(tmpObs) ? fs.readFileSync(tmpObs, 'utf8') : '';
      if (lines.trim()) {
        fs.appendFileSync(path.join(ledgerDir, 'observed.jsonl'), lines);
        console.log('BuildLens audit: appended egress observations to .buildlens/observed.jsonl');
      } else {
        console.log('BuildLens audit: run contacted nothing new; ledger unchanged.');
      }
    } catch (err) {
      console.log(`::warning::BuildLens audit ledger failed (build unaffected): ${err.message}`);
    }
  }

  // Optional encryption of raw events JSONL (fail-open)
  const encryptKeyEnv = process.env['INPUT_ENCRYPT-EVENTS-KEY-ENV'] || '';
  if (encryptKeyEnv && process.env[encryptKeyEnv] && eventsPath && fs.existsSync(eventsPath)) {
    try {
      execFileSync(scoreBin, [
        'encrypt', '-in', eventsPath, '-out', `${eventsPath}.blenc`, '-passphrase-env', encryptKeyEnv,
      ], { stdio: 'ignore' });
      console.log(`BuildLens encrypted raw events to ${eventsPath}.blenc`);
    } catch (err) {
      console.log(`::warning::BuildLens event encryption failed (fail-open): ${err.message}`);
    }
  }

  if (process.env['INPUT_UPLOAD-SARIF'] === 'true' && fs.existsSync(sarifOut)) {
    await uploadSarif(sarifOut).catch((e) => console.log(`::warning::BuildLens SARIF upload failed: ${e.message}`));
  }

  console.log('BuildLens post-processing completed.');
}

// The SARIF only exists once this post step has scored the run, after every
// other step in the job, so a separate upload step can never see it. Upload it
// here instead. Opt-in: nothing leaves the runner unless the user asks.
async function uploadSarif(sarifPath) {
  const token = process.env.INPUT_TOKEN;
  const repo = process.env.GITHUB_REPOSITORY;
  if (!token || !repo) {
    console.log('::warning::BuildLens SARIF upload skipped: no token or repository in the environment');
    return;
  }
  const api = process.env.GITHUB_API_URL || 'https://api.github.com';
  const res = await fetch(`${api}/repos/${repo}/code-scanning/sarifs`, {
    method: 'POST',
    signal: AbortSignal.timeout(10000),
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
    },
    body: JSON.stringify({
      commit_sha: process.env.GITHUB_SHA,
      ref: process.env.GITHUB_REF,
      sarif: require('zlib').gzipSync(fs.readFileSync(sarifPath)).toString('base64'),
      tool_name: 'BuildLens',
    }),
  });
  if (!res.ok) {
    // 403: the job lacks `security-events: write`, or code scanning is off for this private repo.
    throw new Error(`HTTP ${res.status}: ${(await res.text()).slice(0, 200)}`);
  }
  console.log('BuildLens SARIF uploaded to code scanning.');
}

if (require.main === module) {
  post().catch((e) => {
    console.log(`::warning::BuildLens post-run error: ${e.message}`);
  });
}

module.exports = { post, writeDegraded, resolveRulesetVersion, uploadSarif };
