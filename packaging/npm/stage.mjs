#!/usr/bin/env node
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const REPO_ROOT = path.resolve(__dirname, '../..')

export const PLATFORM_TARGETS = [
  { goos: 'linux', goarch: 'amd64', os: 'linux', cpu: 'x64', bin: 'baoan', pkg: '@dev-creations/baoan-linux-x64', dir: 'baoan-linux-x64' },
  { goos: 'linux', goarch: 'arm64', os: 'linux', cpu: 'arm64', bin: 'baoan', pkg: '@dev-creations/baoan-linux-arm64', dir: 'baoan-linux-arm64' },
  { goos: 'darwin', goarch: 'amd64', os: 'darwin', cpu: 'x64', bin: 'baoan', pkg: '@dev-creations/baoan-darwin-x64', dir: 'baoan-darwin-x64' },
  { goos: 'darwin', goarch: 'arm64', os: 'darwin', cpu: 'arm64', bin: 'baoan', pkg: '@dev-creations/baoan-darwin-arm64', dir: 'baoan-darwin-arm64' },
  { goos: 'windows', goarch: 'amd64', os: 'win32', cpu: 'x64', bin: 'baoan.exe', pkg: '@dev-creations/baoan-win32-x64', dir: 'baoan-win32-x64' },
  { goos: 'windows', goarch: 'arm64', os: 'win32', cpu: 'arm64', bin: 'baoan.exe', pkg: '@dev-creations/baoan-win32-arm64', dir: 'baoan-win32-arm64' },
]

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

export function stageNpmPackages({ version, distDir, outDir, repoRoot = REPO_ROOT }) {
  if (!version || !/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(version)) {
    throw new Error(`Invalid semantic version: "${version}"`)
  }
  if (!distDir) throw new Error('--dist directory is required')
  if (!outDir) throw new Error('--out directory is required')

  const licenseSrc = path.join(repoRoot, 'LICENSE')
  const readmeSrc = path.join(repoRoot, 'README.md')
  const templatePkgPath = path.join(repoRoot, 'packaging/npm/baoan/package.json')
  const launcherSrc = path.join(repoRoot, 'packaging/npm/baoan/bin/baoan.js')

  fs.rmSync(outDir, { recursive: true, force: true })
  fs.mkdirSync(outDir, { recursive: true })

  const publishOrder = []

  // 1. Stage all 6 OS/arch binary packages first.
  for (const target of PLATFORM_TARGETS) {
    const ext = target.goos === 'windows' ? '.exe' : ''
    const srcBin = path.join(distDir, 'bin', `baoan_${target.goos}_${target.goarch}${ext}`)
    if (!fs.existsSync(srcBin)) {
      throw new Error(`Missing compiled binary for ${target.pkg}: ${srcBin}`)
    }

    const pkgRelDir = path.join('packages', target.dir)
    const pkgDir = path.join(outDir, pkgRelDir)
    const binDir = path.join(pkgDir, 'bin')
    fs.mkdirSync(binDir, { recursive: true })

    const dstBin = path.join(binDir, target.bin)
    fs.copyFileSync(srcBin, dstBin)
    if (target.os !== 'win32') {
      fs.chmodSync(dstBin, 0o755)
    }

    fs.copyFileSync(licenseSrc, path.join(pkgDir, 'LICENSE'))
    fs.writeFileSync(
      path.join(pkgDir, 'README.md'),
      `# ${target.pkg}\n\nPrebuilt \`baoan\` CLI binary for ${target.os} (${target.cpu}).\n\nInstall the main CLI package instead:\n\n\`\`\`bash\nnpm install -g @dev-creations/baoan\n\`\`\`\n`,
      'utf8',
    )

    const pkgJson = {
      name: target.pkg,
      version,
      description: `Prebuilt Baoan CLI binary for ${target.os} (${target.cpu})`,
      license: 'MIT',
      homepage: 'https://baoan.io',
      repository: {
        type: 'git',
        url: 'git+https://github.com/dev-creations/baoan.io.git',
      },
      bugs: {
        url: 'https://github.com/dev-creations/baoan.io/issues',
      },
      os: [target.os],
      cpu: [target.cpu],
      preferUnplugged: true,
      files: ['bin', 'LICENSE', 'README.md'],
      publishConfig: {
        access: 'public',
        provenance: true,
      },
    }
    fs.writeFileSync(path.join(pkgDir, 'package.json'), JSON.stringify(pkgJson, null, 2) + '\n', 'utf8')
    publishOrder.push({ name: target.pkg, version, dir: pkgRelDir.replace(/\\/g, '/') })
  }

  // 2. Stage the main @dev-creations/baoan wrapper package LAST.
  const mainRelDir = 'main'
  const mainDir = path.join(outDir, mainRelDir)
  const mainBinDir = path.join(mainDir, 'bin')
  fs.mkdirSync(mainBinDir, { recursive: true })

  const templatePkg = JSON.parse(fs.readFileSync(templatePkgPath, 'utf8'))
  const optionalDependencies = {}
  for (const target of PLATFORM_TARGETS) {
    optionalDependencies[target.pkg] = version
  }
  const mainPkg = {
    ...templatePkg,
    version,
    optionalDependencies,
  }
  fs.writeFileSync(path.join(mainDir, 'package.json'), JSON.stringify(mainPkg, null, 2) + '\n', 'utf8')

  // Enforce LF line endings on the Node launcher shebang for Linux/macOS compatibility.
  const launcherContent = fs.readFileSync(launcherSrc, 'utf8').replace(/\r\n/g, '\n')
  const mainBinPath = path.join(mainBinDir, 'baoan.js')
  fs.writeFileSync(mainBinPath, launcherContent, 'utf8')
  fs.chmodSync(mainBinPath, 0o755)

  fs.copyFileSync(licenseSrc, path.join(mainDir, 'LICENSE'))
  fs.copyFileSync(readmeSrc, path.join(mainDir, 'README.md'))

  publishOrder.push({ name: mainPkg.name, version, dir: mainRelDir })
  fs.writeFileSync(path.join(outDir, 'publish-order.json'), JSON.stringify(publishOrder, null, 2) + '\n', 'utf8')

  return publishOrder
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = parseArgs(process.argv.slice(2))
  const order = stageNpmPackages({
    version: args.version,
    distDir: args.dist,
    outDir: args.out,
  })
  console.log(`Staged ${order.length} npm packages in ${args.out}:`)
  for (const item of order) {
    console.log(`  - ${item.name}@${item.version} (${item.dir})`)
  }
}
