import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createRequire } from 'node:module'
import { renderHomebrewFormula } from './homebrew/render.mjs'
import { renderScoopManifest } from './scoop/render.mjs'
import { PLATFORM_TARGETS, stageNpmPackages } from './npm/stage.mjs'

const require = createRequire(import.meta.url)
const { resolveBinaryPath } = require('./npm/baoan/bin/baoan.js')

const SAMPLE_CHECKSUMS = [
  'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  baoan_1.2.3_darwin_amd64.tar.gz',
  'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb  baoan_1.2.3_darwin_arm64.tar.gz',
  'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc  baoan_1.2.3_linux_amd64.tar.gz',
  'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd  baoan_1.2.3_linux_arm64.tar.gz',
  'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee  baoan_1.2.3_windows_amd64.zip',
  'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff  baoan_1.2.3_windows_arm64.zip',
].join('\n')

test('renderHomebrewFormula outputs valid formula with all 4 platform archives and hashes', () => {
  const rb = renderHomebrewFormula({ version: '1.2.3', checksumsText: SAMPLE_CHECKSUMS })
  assert.match(rb, /class Baoan < Formula/)
  assert.match(rb, /version "1\.2\.3"/)
  assert.match(rb, /baoan_#\{version\}_darwin_amd64\.tar\.gz/)
  assert.match(rb, /sha256 "a{64}"/)
  assert.match(rb, /sha256 "b{64}"/)
  assert.match(rb, /sha256 "c{64}"/)
  assert.match(rb, /sha256 "d{64}"/)
  assert.match(rb, /bin\.install "baoan"/)
  assert.doesNotMatch(rb, /\r\n/)
})

test('renderHomebrewFormula throws if any required archive checksum is missing', () => {
  assert.throws(
    () => renderHomebrewFormula({ version: '1.2.3', checksumsText: 'a'.repeat(64) + '  baoan_1.2.3_darwin_amd64.tar.gz' }),
    /Missing SHA256 entry/,
  )
})

test('renderScoopManifest outputs valid JSON with 64bit and arm64 architectures', () => {
  const raw = renderScoopManifest({ version: '1.2.3', checksumsText: SAMPLE_CHECKSUMS })
  const parsed = JSON.parse(raw)
  assert.equal(parsed.version, '1.2.3')
  assert.equal(parsed.bin, 'baoan.exe')
  assert.equal(parsed.architecture['64bit'].hash, 'e'.repeat(64))
  assert.equal(parsed.architecture['64bit'].url, 'https://github.com/dev-creations/baoan.io/releases/download/v1.2.3/baoan_1.2.3_windows_amd64.zip')
  assert.equal(parsed.architecture.arm64.hash, 'f'.repeat(64))
  assert.equal(parsed.autoupdate.hash.url, '$baseurl/SHA256SUMS.txt')
})

test('renderScoopManifest omits arm64 gracefully when only windows_amd64 is present', () => {
  const only64 = 'e'.repeat(64) + '  baoan_1.2.3_windows_amd64.zip\n'
  const parsed = JSON.parse(renderScoopManifest({ version: '1.2.3', checksumsText: only64 }))
  assert.equal(parsed.architecture['64bit'].hash, 'e'.repeat(64))
  assert.equal(parsed.architecture.arm64, undefined)
})

test('stageNpmPackages stages 6 platform packages before main wrapper with matching versions and LF shebang', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'baoan-npm-stage-'))
  try {
    const distDir = path.join(tmp, 'dist')
    const binDir = path.join(distDir, 'bin')
    fs.mkdirSync(binDir, { recursive: true })

    for (const t of PLATFORM_TARGETS) {
      const ext = t.goos === 'windows' ? '.exe' : ''
      fs.writeFileSync(path.join(binDir, `baoan_${t.goos}_${t.goarch}${ext}`), `dummy-${t.dir}`)
    }

    const outDir = path.join(tmp, 'out')
    const order = stageNpmPackages({ version: '1.2.3', distDir, outDir })

    assert.equal(order.length, PLATFORM_TARGETS.length + 1)
    assert.equal(order[order.length - 1].name, '@dev-creations/baoan')

    for (let i = 0; i < PLATFORM_TARGETS.length; i += 1) {
      const entry = order[i]
      const pkgJson = JSON.parse(fs.readFileSync(path.join(outDir, entry.dir, 'package.json'), 'utf8'))
      assert.equal(pkgJson.version, '1.2.3')
      assert.equal(pkgJson.publishConfig.access, 'public')
      assert.equal(pkgJson.publishConfig.provenance, true)
      assert.equal(pkgJson.preferUnplugged, true)
      assert.ok(fs.existsSync(path.join(outDir, entry.dir, 'LICENSE')))
    }

    const mainPkg = JSON.parse(fs.readFileSync(path.join(outDir, 'main', 'package.json'), 'utf8'))
    assert.equal(mainPkg.name, '@dev-creations/baoan')
    assert.equal(mainPkg.version, '1.2.3')
    for (const t of PLATFORM_TARGETS) {
      assert.equal(mainPkg.optionalDependencies[t.pkg], '1.2.3')
    }

    const launcher = fs.readFileSync(path.join(outDir, 'main', 'bin', 'baoan.js'), 'utf8')
    assert.ok(launcher.startsWith('#!/usr/bin/env node\n'))
    assert.doesNotMatch(launcher, /\r\n/)
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})

test('baoan.js resolves platform binary package and reports clear errors on unsupported/missing platforms', () => {
  const resolved = resolveBinaryPath('linux', 'arm64', (spec) => `/mock/${spec}`)
  assert.equal(resolved, '/mock/@dev-creations/baoan-linux-arm64/bin/baoan')

  const winResolved = resolveBinaryPath('win32', 'x64', (spec) => `C:\\mock\\${spec}`)
  assert.equal(winResolved, 'C:\\mock\\@dev-creations/baoan-win32-x64/bin/baoan.exe')

  assert.throws(() => resolveBinaryPath('freebsd', 'x64'), /Unsupported platform "freebsd-x64"/)
  assert.throws(
    () =>
      resolveBinaryPath('darwin', 'arm64', () => {
        throw new Error('MODULE_NOT_FOUND')
      }),
    /Could not find the prebuilt Baoan binary package "@dev-creations\/baoan-darwin-arm64"/,
  )
})
