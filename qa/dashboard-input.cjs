'use strict';

// Build the dashboard and popup fixtures without a user's home or a prior Packet Lab run.
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

function fixtureEnv(home) {
  const env = { HOME: home, CFFIXED_USER_HOME: home, TMPDIR: home, TZ: 'UTC', PATH: process.env.PATH };
  if (process.platform === 'win32') {
    Object.assign(env, {
      SystemRoot: process.env.SystemRoot,
      USERPROFILE: home,
      LOCALAPPDATA: path.join(home, 'AppData', 'Local'),
      APPDATA: path.join(home, 'AppData', 'Roaming'),
      TMP: home,
      TEMP: home,
    });
  }
  return env;
}

function runPython(home, script, ...args) {
  const python = process.env.PYTHON || (process.platform === 'win32' ? 'python' : '/usr/bin/python3');
  return execFileSync(python, ['-X', 'utf8', '-IBS', script, ...args], {
    cwd: home,
    env: fixtureEnv(home),
    encoding: 'utf8',
    maxBuffer: 8 * 1024 * 1024,
  });
}

function fixture(script, root = path.resolve(__dirname, '..')) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'sillage-fixture-'));
  try {
    return JSON.parse(runPython(home, path.join(__dirname, script), root));
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
}

module.exports = {
  dashboardInput: (root) => fixture('dashboard-fixture.py', root),
  graphInput: () => fixture('graph-fixture.py'),
  siteInput: () => fixture('site-fixture.py'),
  fixtureEnv,
  runPython,
};
