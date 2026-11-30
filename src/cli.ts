#!/usr/bin/env node
/**
 * CSPSmith CLI
 * Author: Jatin Sharma (https://jatinsh.netlify.app/)
 */

import fs from 'fs';
import { CspAuditor } from './core/cspAuditor.js';
import { CspParser } from './core/cspParser.js';
import { StudioServer } from './studio/server.js';
import { SecurityHeadersBundle } from './types.js';

const VERSION = '1.0.0';

function printHelp() {
  console.log(`
CSPSmith v${VERSION} — CSP & Security Headers Linter, XSS Bypass Simulator & Nonce Hardener

USAGE:
  cspsmith <command> [options]

COMMANDS:
  studio [--port 7575]                 Launch Embedded Bento Grid Studio
  audit <bundle.json|preset-name>      Audit CSP & headers (--json, --md, --fail-under N)
  presets                              List built-in security header presets
  version                              Print version
  help                                 Show help
`);
}

async function main() {
  const args = process.argv.slice(2);
  const cmd = args[0] || 'help';

  switch (cmd) {
    case 'presets': {
      console.log('\nBuilt-in CSPSmith Presets:');
      for (const b of CspParser.getBuiltInBundles()) {
        console.log(`  - ${b.name}`);
      }
      console.log('');
      break;
    }
    case 'audit': {
      const target = args[1] || 'legacy-xss-exposed';
      const preset = CspParser.getBuiltInBundles().find((b) => b.name === target);
      const bundle: SecurityHeadersBundle = preset
        ? preset
        : (JSON.parse(fs.readFileSync(target, 'utf8')) as SecurityHeadersBundle);
      const report = CspAuditor.audit(bundle);

      if (args.includes('--json')) {
        console.log(JSON.stringify(report, null, 2));
      } else if (args.includes('--md')) {
        console.log(CspAuditor.toMarkdown(report));
      } else {
        const blocked = report.attackSimulation.filter((a) => a.blocked).length;
        console.log(
          `\nCSPSmith Audit: ${report.bundleName} -> ${report.healthScore}/100 [Grade ${report.grade}] | Attacks Blocked: ${blocked}/${report.attackSimulation.length}\n`
        );
        for (const f of report.findings) {
          console.log(`  [${f.severity.toUpperCase()}] ${f.ruleId}: ${f.title}`);
        }
        console.log('');
      }

      const failIdx = args.indexOf('--fail-under');
      if (failIdx !== -1 && args[failIdx + 1]) {
        if (report.healthScore < Number(args[failIdx + 1])) {
          process.exit(1);
        }
      }
      break;
    }
    case 'studio': {
      const pIdx = args.indexOf('--port');
      const port = pIdx !== -1 && args[pIdx + 1] ? parseInt(args[pIdx + 1], 10) : 7575;
      const studio = new StudioServer(port);
      await studio.start();
      console.log(`CSPSmith Bento Grid Studio live at http://localhost:${port}`);
      break;
    }
    case 'version':
    case '-v':
    case '--version':
      console.log(`v${VERSION}`);
      break;
    default:
      printHelp();
      break;
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
