#!/usr/bin/env node
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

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

export function parseChecksums(text) {
  const map = new Map()
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line) continue
    const match = /^([a-fA-F0-9]{64})\s+\*?(.+)$/.exec(line)
    if (!match) {
      throw new Error(`Invalid SHA256SUMS line: "${line}"`)
    }
    map.set(match[2].trim(), match[1].toLowerCase())
  }
  return map
}

export function renderHomebrewFormula({ version, checksumsText, repo = 'dev-creations/baoan.io' }) {
  if (!version || !/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(version)) {
    throw new Error(`Invalid semantic version: "${version}"`)
  }
  const sums = parseChecksums(checksumsText)
  const required = {
    darwinAmd64: `baoan_${version}_darwin_amd64.tar.gz`,
    darwinArm64: `baoan_${version}_darwin_arm64.tar.gz`,
    linuxAmd64: `baoan_${version}_linux_amd64.tar.gz`,
    linuxArm64: `baoan_${version}_linux_arm64.tar.gz`,
  }
  const hashes = {}
  for (const [k, filename] of Object.entries(required)) {
    const hash = sums.get(filename)
    if (!hash) {
      throw new Error(`Missing SHA256 entry for "${filename}" in SHA256SUMS.txt`)
    }
    hashes[k] = hash
  }

  return `# typed: false
# frozen_string_literal: true

class Baoan < Formula
  desc "Self-hosted open-source secret manager, syncs, Agent Vault & Radar CLI"
  homepage "https://baoan.io"
  version "${version}"
  license "MIT"

  on_macos do
    on_intel do
      url "https://github.com/${repo}/releases/download/v#{version}/baoan_#{version}_darwin_amd64.tar.gz"
      sha256 "${hashes.darwinAmd64}"
    end
    on_arm do
      url "https://github.com/${repo}/releases/download/v#{version}/baoan_#{version}_darwin_arm64.tar.gz"
      sha256 "${hashes.darwinArm64}"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/${repo}/releases/download/v#{version}/baoan_#{version}_linux_amd64.tar.gz"
      sha256 "${hashes.linuxAmd64}"
    end
    on_arm do
      url "https://github.com/${repo}/releases/download/v#{version}/baoan_#{version}_linux_arm64.tar.gz"
      sha256 "${hashes.linuxArm64}"
    end
  end

  def install
    bin.install "baoan"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/baoan --version")
  end
end
`
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = parseArgs(process.argv.slice(2))
  if (!args.version || !args.checksums || !args.out) {
    throw new Error('Usage: render.mjs --version <X.Y.Z> --checksums <SHA256SUMS.txt> --out <Formula/baoan.rb>')
  }
  const checksumsText = fs.readFileSync(args.checksums, 'utf8')
  const formula = renderHomebrewFormula({
    version: args.version,
    checksumsText,
    repo: args.repo || 'dev-creations/baoan.io',
  })
  fs.mkdirSync(path.dirname(args.out), { recursive: true })
  fs.writeFileSync(args.out, formula, 'utf8')
  console.log(`Wrote Homebrew formula to ${args.out} (v${args.version})`)
}
