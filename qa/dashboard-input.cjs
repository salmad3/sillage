'use strict';

// Share the same offline engine input between the renderer and browser tests.
// Neither depends on a previous Packet Lab run or a user's home directory.
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

module.exports = function dashboardInput(root = path.resolve(__dirname, '..')) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'sillage-fixture-'));
  try {
    return JSON.parse(
      execFileSync(process.env.PYTHON || '/usr/bin/python3', ['-IBS', path.join(__dirname, 'dashboard-fixture.py'), root], {
        cwd: home,
        env: { HOME: home, CFFIXED_USER_HOME: home, TMPDIR: home, TZ: 'UTC', PATH: process.env.PATH },
        encoding: 'utf8',
        maxBuffer: 8 * 1024 * 1024,
      }),
    );
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
};
