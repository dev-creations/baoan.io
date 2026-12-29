#!/usr/bin/env node
'use strict'

const { spawnSync } = require('node:child_process')

const PLATFORMS = {
  'linux-x64': { pkg: '@dev-creations/baoan-linux-x64', bin: 'bin/baoan' },
  'linux-arm64': { pkg: '@dev-creations/baoan-linux-arm64', bin: 'bin/baoan' },
  'darwin-x64': { pkg: '@dev-creations/baoan-darwin-x64', bin: 'bin/baoan' },
  'darwin-arm64': { pkg: '@dev-creations/baoan-darwin-arm64', bin: 'bin/baoan' },
  'win32-x64': { pkg: '@dev-creations/baoan-win32-x64', bin: 'bin/baoan.exe' },
  'win32-arm64': { pkg: '@dev-creations/baoan-win32-arm64', bin: 'bin/baoan.exe' },
}

function resolveBinaryPath(
  platform = process.platform,
  arch = process.arch,
  resolveFn = require.resolve,
) {
  const override = process.env.BAOAN_BINARY_PATH
  if (override && override.trim() !== '') {
    return override.trim()
  }

  const key = `${platform}-${arch}`
  const target = PLATFORMS[key]
  if (!target) {
    const supported = Object.keys(PLATFORMS).join(', ')
    throw new Error(
      `Unsupported platform "${key}" for @dev-creations/baoan.\n` +
        `Supported platforms: ${supported}.\n` +
        `Download a binary or build from source at https://github.com/dev-creations/baoan.io/releases`,
    )
  }

  try {
    return resolveFn(`${target.pkg}/${target.bin}`)
  } catch {
    throw new Error(
      `Could not find the prebuilt Baoan binary package "${target.pkg}".\n` +
        `If you installed with --omit=optional or --no-optional, reinstall without that flag, ` +
        `or install "${target.pkg}" explicitly.`,
    )
  }
}

function main() {
  let binPath
  try {
    binPath = resolveBinaryPath()
  } catch (err) {
    process.stderr.write(`baoan: ${err.message}\n`)
    process.exit(1)
  }

  const result = spawnSync(binPath, process.argv.slice(2), {
    stdio: 'inherit',
  })

  if (result.error) {
    process.stderr.write(`baoan: failed to execute ${binPath}: ${result.error.message}\n`)
    process.exit(1)
  }
  if (result.signal) {
    process.kill(process.pid, result.signal)
    return
  }
  process.exit(result.status ?? 1)
}

module.exports = { PLATFORMS, resolveBinaryPath }

if (require.main === module) {
  main()
}
