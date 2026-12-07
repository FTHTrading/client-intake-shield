#!/usr/bin/env node
/**
 * Zero-execution static pre-flight repository malware scanner.
 * Inspects untrusted repositories for supply-chain and Contagious Interview indicators
 * without executing npm install, build tools, or IDE tasks.
 */

import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const SEVERITY_RANK = {
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};

const DEFAULT_EXCLUDES = new Set(['.git', 'node_modules', 'dist', 'build', '.next']);

const BUILD_CONFIG_PATTERN =
  /(?:^|\/)(?:vite\.config|tailwind\.config|postcss\.config|webpack\.config|next\.config|rollup\.config)\.[cm]?[jt]s$/i;
const IDE_TASK_PATTERN = /(?:^|\/)(?:\.vscode\/tasks\.json|Makefile)$/i;
const CODE_OR_HTML_PATTERN = /\.(?:[cm]?[jt]sx?|html?)$/i;

const LIFECYCLE_KEYS = new Set([
  'preinstall',
  'install',
  'postinstall',
  'prepare',
  'prepublish',
  'prepublishOnly',
]);

const LIFECYCLE_DANGER_RE = new RegExp(
  '(?:curl|wget|powershell|pwsh|cmd\\s+/c|bash\\s+-c|sh\\s+-c|node\\s+-e|' +
    'child_' +
    'process|ev' +
    'al\\(|Func' +
    'tion\\(|base64|https?://)',
  'i',
);

const CHILD_PROCESS_RE = new RegExp(
  '(?:child_' + 'process|exec' + 'Sync|spawn' + 'Sync|\\bexec\\s*\\(|\\bspawn\\s*\\()',
  'i',
);

const DYNAMIC_EXEC_RE = new RegExp('(?:\\bev' + 'al\\s*\\(|\\bnew\\s+Func' + 'tion\\s*\\(|\\bFunc' + 'tion\\s*\\()', 'i');
const OBFUSCATION_RE = new RegExp(
  '(?:\\batob\\s*\\(|Buffer\\.from\\([^)]*base64|String\\.fromCharCode|\\\\x[0-9a-fA-F]{2})',
  'i',
);

const NETWORK_EGRESS_RE = new RegExp(
  '(?:\\bfetch\\s*\\(|https?\\.get\\s*\\(|https?\\.request\\s*\\(|\\baxios\\b|XMLHttpRequest|\\bWebSocket\\b)',
  'i',
);

const BIDI_TROJAN_RE = /[\u200B-\u200F\u202A-\u202E\u2066-\u2069]/;

const SENSITIVE_PATHS = [
  'id_' + 'rsa',
  'id_' + 'ed25519',
  '.aws/' + 'credentials',
  'Meta' + 'Mask',
  'Phan' + 'tom',
  'Key' + 'chain',
  'Login ' + 'Data',
  'solana/' + 'id.json',
];

const SINGLE_LINE_BLOB_LIMIT = 2000;

function normalizeRelPath(filePath) {
  return filePath.replace(/\\/g, '/');
}

function isBuildOrIdeConfig(relPath) {
  return BUILD_CONFIG_PATTERN.test(relPath) || IDE_TASK_PATTERN.test(relPath);
}

/**
 * Scan a single file's text content and return normalized findings.
 * @param {string} relPath - Repository-relative path.
 * @param {string} content - UTF-8 file contents.
 * @returns {Array<{ruleId: string, severity: string, file: string, line: number, message: string}>}
 */
export function scanFileContent(relPath, content) {
  const normalized = normalizeRelPath(relPath);
  const findings = [];
  const lines = content.split(/\r?\n/);

  if (normalized === 'package.json' || normalized.endsWith('/package.json')) {
    try {
      const pkg = JSON.parse(content);
      const scripts = pkg && typeof pkg.scripts === 'object' && pkg.scripts !== null ? pkg.scripts : {};
      for (const [hook, cmd] of Object.entries(scripts)) {
        if (LIFECYCLE_KEYS.has(hook) && typeof cmd === 'string' && LIFECYCLE_DANGER_RE.test(cmd)) {
          findings.push({
            ruleId: 'CI-001',
            severity: 'CRITICAL',
            file: normalized,
            line: 1,
            message: `Dangerous command or network primitive in npm lifecycle script "${hook}".`,
          });
        }
      }
    } catch {
      findings.push({
        ruleId: 'CI-001',
        severity: 'MEDIUM',
        file: normalized,
        line: 1,
        message: 'Malformed package.json could not be parsed cleanly.',
      });
    }
  }

  const inBuildConfig = isBuildOrIdeConfig(normalized);
  const isCodeOrHtml = CODE_OR_HTML_PATTERN.test(normalized) || inBuildConfig;

  if (inBuildConfig && CHILD_PROCESS_RE.test(content)) {
    const lineIdx = lines.findIndex((line) => CHILD_PROCESS_RE.test(line));
    findings.push({
      ruleId: 'CI-001',
      severity: 'CRITICAL',
      file: normalized,
      line: lineIdx >= 0 ? lineIdx + 1 : 1,
      message: 'Process execution primitive detected inside build or IDE configuration file.',
    });
  }

  if (isCodeOrHtml && DYNAMIC_EXEC_RE.test(content) && OBFUSCATION_RE.test(content)) {
    const lineIdx = lines.findIndex((line) => DYNAMIC_EXEC_RE.test(line) || OBFUSCATION_RE.test(line));
    findings.push({
      ruleId: 'CI-002',
      severity: 'CRITICAL',
      file: normalized,
      line: lineIdx >= 0 ? lineIdx + 1 : 1,
      message: 'Dynamic execution combined with obfuscation or base64 decoding detected.',
    });
  }

  if (inBuildConfig && NETWORK_EGRESS_RE.test(content)) {
    const lineIdx = lines.findIndex((line) => NETWORK_EGRESS_RE.test(line));
    findings.push({
      ruleId: 'CI-003',
      severity: 'HIGH',
      file: normalized,
      line: lineIdx >= 0 ? lineIdx + 1 : 1,
      message: 'Outbound network client call detected inside build, style, or IDE configuration.',
    });
  }

  for (let i = 0; i < lines.length; i++) {
    if (BIDI_TROJAN_RE.test(lines[i])) {
      findings.push({
        ruleId: 'CI-004',
        severity: 'HIGH',
        file: normalized,
        line: i + 1,
        message: 'Hidden Unicode BiDi or zero-width Trojan Source character detected.',
      });
      break;
    }
  }

  if (isCodeOrHtml) {
    const lower = content.toLowerCase();
    for (const token of SENSITIVE_PATHS) {
      if (lower.includes(token.toLowerCase())) {
        const lineIdx = lines.findIndex((line) => line.toLowerCase().includes(token.toLowerCase()));
        findings.push({
          ruleId: 'CI-005',
          severity: 'HIGH',
          file: normalized,
          line: lineIdx >= 0 ? lineIdx + 1 : 1,
          message: `Reference to sensitive credential, SSH, or wallet path ("${token}").`,
        });
        break;
      }
    }
  }

  if (isCodeOrHtml || normalized.endsWith('.json')) {
    for (let i = 0; i < lines.length; i++) {
      if (lines[i].length > SINGLE_LINE_BLOB_LIMIT) {
        findings.push({
          ruleId: 'CI-006',
          severity: 'MEDIUM',
          file: normalized,
          line: i + 1,
          message: `Oversized single line (${lines[i].length} chars) may conceal off-screen payload.`,
        });
        break;
      }
    }
  }

  return findings;
}

function collectFiles(rootDir, currentDir, excludes, outFiles) {
  const entries = fs.readdirSync(currentDir, { withFileTypes: true });
  for (const entry of entries) {
    if (excludes.has(entry.name)) continue;
    const fullPath = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      collectFiles(rootDir, fullPath, excludes, outFiles);
    } else if (entry.isFile()) {
      outFiles.push({
        fullPath,
        relPath: normalizeRelPath(path.relative(rootDir, fullPath)),
      });
    }
  }
}

/**
 * Recursively scan one or more target paths without executing repository code.
 * @param {string} targetPath - Directory or file path to inspect.
 * @param {{excludes?: Set<string>}} [options]
 * @returns {{target: string, filesScanned: number, findings: Array, blocked: boolean}}
 */
export function scanDirectory(targetPath, options = {}) {
  const resolved = path.resolve(targetPath);
  const excludes = options.excludes ?? DEFAULT_EXCLUDES;
  const stat = fs.statSync(resolved);
  const targets = [];

  if (stat.isFile()) {
    targets.push({ fullPath: resolved, relPath: path.basename(resolved) });
  } else {
    collectFiles(resolved, resolved, excludes, targets);
  }

  const findings = [];
  for (const item of targets) {
    let content;
    try {
      content = fs.readFileSync(item.fullPath, 'utf8');
    } catch {
      continue;
    }
    findings.push(...scanFileContent(item.relPath, content));
  }

  const blocked = findings.some((f) => SEVERITY_RANK[f.severity] >= SEVERITY_RANK.HIGH);
  return {
    target: resolved,
    filesScanned: targets.length,
    findings,
    blocked,
  };
}

function parseCliArgs(argv) {
  const paths = [];
  const excludes = new Set(DEFAULT_EXCLUDES);
  let json = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--json') {
      json = true;
    } else if (arg === '--exclude' && i + 1 < argv.length) {
      excludes.add(argv[++i]);
    } else if (!arg.startsWith('-')) {
      paths.push(arg);
    }
  }

  return {
    paths: paths.length > 0 ? paths : ['.'],
    excludes,
    json,
  };
}

function main() {
  try {
    const { paths, excludes, json } = parseCliArgs(process.argv.slice(2));
    const reports = paths.map((p) => scanDirectory(p, { excludes }));
    const totalFiles = reports.reduce((acc, r) => acc + r.filesScanned, 0);
    const allFindings = reports.flatMap((r) => r.findings);
    const blocked = reports.some((r) => r.blocked);

    if (json) {
      console.log(
        JSON.stringify(
          {
            filesScanned: totalFiles,
            blocked,
            findings: allFindings,
          },
          null,
          2,
        ),
      );
    } else {
      console.log(`[client-intake-shield] Scanned ${totalFiles} file(s). Findings: ${allFindings.length}.`);
      for (const f of allFindings) {
        console.log(`  [${f.severity}] ${f.ruleId} ${f.file}:${f.line} - ${f.message}`);
      }
      console.log(blocked ? 'STATUS: BLOCKED (HIGH/CRITICAL findings detected)' : 'STATUS: CLEAN');
    }

    process.exit(blocked ? 2 : 0);
  } catch (err) {
    console.error(`[client-intake-shield] Error: ${err.message}`);
    process.exit(1);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main();
}
