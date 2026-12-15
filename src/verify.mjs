// Download the OmniForge scanner and verify its release signatures before first use.
// Mirrors the install steps at https://omniforge.biz/docs#install. Node.js standard library only.

import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// The scanner release this server runs and the pins that authenticate it. Update all three
// together, from the same values the website uses (omniforge-site src/config/versions.ts).
export const SCANNER_TAG = 'v1.4.3';
export const RELEASE_KEY_FINGERPRINT = '91903adc5643932e1eeec5fd72dd75b0cc140d2cf83eb53d9bc450ca328e762d';
export const TRUST_TOOL_SHA256 = 'b18c672e8a78a86120a20abf70545a38784cd1a93de871cfda2531514be9c51a';

const RELEASE_REPO = 'OmniForge-Labs/blast-radius-action';
const USER_AGENT = 'omniforge-mcp';

export function platformAsset(platform = process.platform, arch = process.arch) {
  if (platform === 'linux' && arch === 'x64') return 'omniforge-linux-x86_64-musl.tar.gz';
  if (platform === 'linux' && arch === 'arm64') return 'omniforge-linux-aarch64-musl.tar.gz';
  if (platform === 'darwin' && arch === 'arm64') return 'omniforge-macos-aarch64.tar.gz';
  if (platform === 'darwin' && arch === 'x64') return 'omniforge-macos-x86_64.tar.gz';
  throw new Error(`No OmniForge scanner build for ${platform}/${arch}. On Windows, use WSL, or set OMNIFORGE_BIN.`);
}

const sha256 = (data) => createHash('sha256').update(data).digest('hex');

const isOffline = () => /^(1|true|yes)$/i.test(process.env.OMNIFORGE_OFFLINE ?? '');

async function fetchBuffer(url) {
  let res;
  try {
    res = await fetch(url, {
      redirect: 'follow',
      headers: { 'User-Agent': USER_AGENT },
      signal: AbortSignal.timeout(30_000),
    });
  } catch (err) {
    throw new Error(
      `Network download failed for ${url} (${err instanceof Error ? err.message : String(err)}). ` +
        `For offline use, install the verified ${SCANNER_TAG} scanner and set OMNIFORGE_BIN.`,
    );
  }
  if (!res.ok) throw new Error(`HTTP ${res.status} downloading ${url}`);
  return Buffer.from(await res.arrayBuffer());
}

/** Download the archive, its signature, the release key and the verification tool into `dir`. */
export async function downloadReleaseFiles(dir, asset = platformAsset()) {
  const base = `https://github.com/${RELEASE_REPO}/releases/download/${SCANNER_TAG}`;
  const files = {
    [asset]: `${base}/${asset}`,
    [`${asset}.ofsig`]: `${base}/${asset}.ofsig`,
    'omniforge-trust.mjs': `${base}/omniforge-trust.mjs`,
    'release.ofpub': `https://raw.githubusercontent.com/${RELEASE_REPO}/${SCANNER_TAG}/release.ofpub`,
  };
  for (const [name, url] of Object.entries(files)) {
    fs.writeFileSync(path.join(dir, name), await fetchBuffer(url));
  }
  return Object.keys(files);
}

/**
 * Throw unless `asset` in `dir` carries valid Ed25519 and ML-DSA-65 signatures for SCANNER_TAG
 * from the pinned release key, checked by the pinned verification tool.
 */
export function verifyDownloadedRelease(dir, asset = platformAsset()) {
  const major = Number(process.versions.node.split('.')[0]);
  if (major < 22) throw new Error('Node.js 22 or newer is needed to verify the scanner signatures.');

  const tool = fs.readFileSync(path.join(dir, 'omniforge-trust.mjs'));
  if (sha256(tool) !== TRUST_TOOL_SHA256) {
    throw new Error('omniforge-trust.mjs does not match the pinned digest. Refusing to run it.');
  }
  // The fingerprint covers the key text without trailing newlines (as `$(cat release.ofpub)`).
  const key = fs.readFileSync(path.join(dir, 'release.ofpub'), 'utf8').replace(/\n+$/, '');
  if (sha256(key) !== RELEASE_KEY_FINGERPRINT) {
    throw new Error('release.ofpub does not match the pinned OmniForge release key.');
  }
  const check = spawnSync(process.execPath, ['omniforge-trust.mjs', 'verify-release', 'release.ofpub', SCANNER_TAG, asset], {
    cwd: dir,
    encoding: 'utf8',
  });
  if (check.status !== 0) {
    throw new Error(`Signature verification failed for ${asset}. Refusing to install it.\n${(check.stdout + check.stderr).trim()}`);
  }
}

let installing;

/** Path to a verified scanner for SCANNER_TAG, downloading it once into `cacheRoot`. */
export function installScanner(cacheRoot = path.join(os.homedir(), '.cache', 'omniforge')) {
  const target = path.join(cacheRoot, SCANNER_TAG);
  const bin = path.join(target, 'omniforge');
  if (fs.existsSync(bin)) return Promise.resolve(bin);
  if (isOffline()) {
    return Promise.reject(
      new Error(
        `Offline mode (OMNIFORGE_OFFLINE) is enabled and the pinned ${SCANNER_TAG} scanner is not cached at ${bin}. ` +
          'Set OMNIFORGE_BIN to a pre-installed verified scanner binary.',
      ),
    );
  }
  installing ??= (async () => {
    let work;
    try {
      const asset = platformAsset();
      fs.mkdirSync(cacheRoot, { recursive: true });
      work = fs.mkdtempSync(path.join(cacheRoot, `.${SCANNER_TAG}-`));
      const downloaded = await downloadReleaseFiles(work, asset);
      verifyDownloadedRelease(work, asset);
      execFileSync('tar', ['-xzf', asset, 'omniforge', 'BINARY-NOTICE.txt'], { cwd: work });
      fs.chmodSync(path.join(work, 'omniforge'), 0o755);
      for (const name of downloaded) fs.rmSync(path.join(work, name));
      try {
        fs.renameSync(work, target);
      } catch (err) {
        if (!fs.existsSync(bin)) throw err; // another process finished first
      }
      return bin;
    } finally {
      if (work) fs.rmSync(work, { recursive: true, force: true });
      installing = undefined;
    }
  })();
  return installing;
}
