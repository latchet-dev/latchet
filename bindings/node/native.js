'use strict'

// Loads the platform addon next to this file.
//
// The build script writes the addon as latchet-node.<platform>-<arch>-<abi>.node,
// so one package directory can hold the artifacts for several machines. A
// generic latchet-node.node name is accepted too, which is what a development
// build or a custom cross build produces.

const { existsSync, readFileSync } = require('node:fs')
const { join } = require('node:path')

const SUPPORTED = {
  linux: ['x64', 'arm64', 'riscv64'],
  darwin: ['x64', 'arm64'],
  win32: ['x64', 'arm64'],
}

function isMusl() {
  if (process.platform !== 'linux') {
    return false
  }
  try {
    return readFileSync('/usr/bin/ldd', 'utf8').includes('musl')
  } catch {
    // No ldd; fall back to the process report below.
  }
  const report =
    typeof process.report?.getReport === 'function'
      ? process.report.getReport()
      : null
  if (!report) {
    return false
  }
  if (report.header && report.header.glibcVersionRuntime) {
    return false
  }
  return (
    Array.isArray(report.sharedObjects) &&
    report.sharedObjects.some(
      (file) => file.includes('libc.musl-') || file.includes('ld-musl-'),
    )
  )
}

function targetTag() {
  const { platform, arch } = process
  const architectures = SUPPORTED[platform]
  if (!architectures || !architectures.includes(arch)) {
    throw new Error(
      `Latchet does not ship a Node.js addon for ${platform}-${arch}. Supported platforms are Linux x64/arm64/riscv64, macOS x64/arm64 and Windows x64/arm64.`,
    )
  }
  if (platform === 'linux') {
    return `linux-${arch}-${isMusl() ? 'musl' : 'gnu'}`
  }
  if (platform === 'darwin') {
    return `darwin-${arch}`
  }
  return `win32-${arch}-msvc`
}

function load() {
  const tag = targetTag()
  const candidates = []
  if (process.env.LATCHET_NODE_ADDON) {
    candidates.push(process.env.LATCHET_NODE_ADDON)
  }
  candidates.push(join(__dirname, `latchet-node.${tag}.node`))
  candidates.push(join(__dirname, 'latchet-node.node'))
  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return require(candidate)
    }
  }
  // When installed from npm with optional platform packages, each platform
  // prebuild ships as `latchet-<target>` beside this main package. npm refuses
  // that name for Windows x64.
  const platformPkg =
    tag === 'win32-x64-msvc' ? 'latchet-windows-x64' : `latchet-${tag}`
  try {
    return require(platformPkg)
  } catch (err) {
    if (err && err.code !== 'MODULE_NOT_FOUND') {
      throw err
    }
  }
  const error = new Error(
    `The Latchet native addon for ${tag} was not found. Run bindings/node/build.sh on this machine, or install a package that ships the artifact for this platform.`,
  )
  error.code = 'LATCHET_ADDON_NOT_FOUND'
  throw error
}

module.exports = load()
