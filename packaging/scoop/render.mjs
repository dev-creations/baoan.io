#!/usr/bin/env node
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseChecksums } from '../homebrew/render.mjs'

function parseArgs(argv) {
  const args = {}
  for (let i = 0; i < argv.length; i += 1) {
    const key = argv[i]
    if (key.startsWith('--')) {
      args[key.slice(2)] = argv[i + 1]
      i += 1
    }
  }
  return args
}

export function renderScoopManifest({ version, checksumsText, repo = 'dev-creations/baoan.io' }) {
  if (!version || !/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(version)) {
    throw new Error(`Invalid semantic version: "${version}"`)
  }
  const sums = parseChecksums(checksumsText)
  const amd64File = `baoan_${version}_windows_amd64.zip`
  const amd64Hash = sums.get(amd64File)
  if (!amd64Hash) {
    throw new Error(`Missing SHA256 entry for "${amd64File}" in SHA256SUMS.txt`)
  }

  const architecture = {
    '64bit': {
      url: `https://github.com/${repo}/releases/download/v${version}/${amd64File}`,
      hash: amd64Hash,
    },
  }
  const autoupdateArch = {
    '64bit': {
      url: `https://github.com/${repo}/releases/download/v$version/baoan_$version_windows_amd64.zip`,
    },
  }

  const arm64File = `baoan_${version}_windows_arm64.zip`
  const arm64Hash = sums.get(arm64File)
  if (arm64Hash) {
    architecture.arm64 = {
      url: `https://github.com/${repo}/releases/download/v${version}/${arm64File}`,
      hash: arm64Hash,
    }
    autoupdateArch.arm64 = {
      url: `https://github.com/${repo}/releases/download/v$version/baoan_$version_windows_arm64.zip`,
    }
  }

  const manifest = {
    version,
    description: 'Self-hosted open-source secret manager, syncs, Agent Vault & Radar CLI',
    homepage: 'https://baoan.io',
    license: 'MIT',
    architecture,
    bin: 'baoan.exe',
    checkver: {
      github: `https://github.com/${repo}`,
    },
    autoupdate: {
      architecture: autoupdateArch,
      hash: {
        url: '$baseurl/SHA256SUMS.txt',
      },
    },
  }

  return JSON.stringify(manifest, null, 2) + '\n'
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = parseArgs(process.argv.slice(2))
  if (!args.version || !args.checksums || !args.out) {
    throw new Error('Usage: render.mjs --version <X.Y.Z> --checksums <SHA256SUMS.txt> --out <bucket/baoan.json>')
  }
  const checksumsText = fs.readFileSync(args.checksums, 'utf8')
  const manifest = renderScoopManifest({
    version: args.version,
    checksumsText,
    repo: args.repo || 'dev-creations/baoan.io',
  })
  fs.mkdirSync(path.dirname(args.out), { recursive: true })
  fs.writeFileSync(args.out, manifest, 'utf8')
  console.log(`Wrote Scoop manifest to ${args.out} (v${args.version})`)
}
