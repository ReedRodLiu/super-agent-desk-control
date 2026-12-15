#!/usr/bin/env node
/**
 * Bridge to the *installed* Vendor's approval implementation.
 *
 * M1-T1 requires that the coordinator stops re-implementing the Vendor's canonical
 * approval payload, its signature encoding, its field order and its strict schema. This
 * process imports the Vendor's own `lib/local-operator.js` and exposes four calls:
 *
 *   payload  {approval}                     -> {payload}
 *   sign     {approval, privateKey}         -> {signature}
 *   verify   {approval, publicKey, ...}     -> {ok, error, detail}
 *   info     {}                             -> {version, libPath, libSha256, ...}
 *
 * Nothing here re-derives the canonical payload: `approvalPayload`, `ApprovalSchema`,
 * `LocalOperatorConfigSchema` and `approvalError` are the Vendor's own functions.
 *
 * The Vendor module is ESM (`package.json` has `"type": "module"`), so this file is `.mjs`
 * and is executed with the node that ships next to the app.
 */

import { createHash } from 'node:crypto'
import { createPrivateKey, sign as nodeSign } from 'node:crypto'
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

function readStdin() {
  return new Promise((resolvePromise, reject) => {
    const chunks = []
    process.stdin.on('data', chunk => chunks.push(chunk))
    process.stdin.on('end', () => resolvePromise(Buffer.concat(chunks).toString('utf8')))
    process.stdin.on('error', reject)
  })
}

function sha256File(path) {
  return createHash('sha256').update(readFileSync(path)).digest('hex')
}


/** Every file reachable from `entry` by relative or package import, as vendor-relative paths. */
function moduleClosure(vendorRoot, entries) {
  const specifier = /(?:from\s*|import\s*\(?\s*|require\s*\(\s*)["']([^"']+)["']/g
  const seen = new Set()
  const queue = Array.isArray(entries) ? [...entries] : [entries]
  const resolveFrom = (from, spec) => {
    const candidates = []
    if (spec.startsWith('.')) {
      const base = resolve(dirname(from), spec)
      candidates.push(base, `${base}.js`, `${base}.mjs`, `${base}.cjs`, join(base, 'index.js'))
    } else {
      // Walk up looking for the package, exactly as node does.
      let directory = dirname(from)
      for (;;) {
        const root = join(directory, 'node_modules', spec)
        candidates.push(root, `${root}.js`, join(root, 'index.js'))
        if (dirname(directory) === directory) break
        directory = dirname(directory)
      }
    }
    return candidates.find(candidate => existsSync(candidate) && !statSync(candidate).isDirectory())
  }
  while (queue.length) {
    const current = queue.pop()
    if (seen.has(current) || !existsSync(current)) continue
    seen.add(current)
    if (!/\.(js|mjs|cjs)$/.test(current)) continue
    const body = readFileSync(current, 'utf8')
    for (const match of body.matchAll(specifier)) {
      const target = resolveFrom(current, match[1])
      if (target && target.startsWith(vendorRoot)) queue.push(target)
    }
  }
  return [...seen].map(file => relative(vendorRoot, file)).sort()
}

/** Every file under one directory, as relative paths in sorted order. */
function directoryFiles(root, directory) {
  const found = []
  const walk = (current) => {
    for (const entry of readdirSync(current, { withFileTypes: true })) {
      const path = join(current, entry.name)
      if (entry.isDirectory()) walk(path)
      else if (entry.isFile()) found.push(relative(root, path))
    }
  }
  if (existsSync(directory)) walk(directory)
  return found.sort()
}

/** The Merkle root over a file list: path, NUL, bytes, NUL — in sorted order. */
function closureRoot(files, vendorRootForRoot) {
  const hash = createHash('sha256')
  for (const file of files) {
    hash.update(file)
    hash.update(Buffer.from([0]))
    hash.update(readFileSync(join(vendorRootForRoot, file)))
    hash.update(Buffer.from([0]))
  }
  return hash.digest('hex')
}

async function main() {
  const [libArg, mode] = process.argv.slice(2)
  if (!libArg || !mode) {
    process.stderr.write('usage: vendor_approval_bridge.mjs <vendor-local-operator-lib> <payload|sign|verify|info>\n')
    process.exit(2)
  }
  const libPath = resolve(libArg)
  const vendor = await import(pathToFileURL(libPath).href)
  const vendorRoot = resolve(dirname(libPath), '..')

  if (mode === 'info') {
    const packagePath = join(vendorRoot, 'package.json')
    const sourcePath = join(vendorRoot, 'src/sources/local-operator.ts')
    // The write lifecycle is a second contract with this same package: the file below is
    // the one that decides whether a write-gate lease is released or retained. Pinning
    // only the approval path let a different executor pass as "the accepted Vendor"
    // (M4 §五 GS-12), so both halves are measured.
    const executorDirectory = join(vendorRoot, 'src/executor')
  const executorFiles = directoryFiles(vendorRoot, executorDirectory)
    const executorBundlePath = join(vendorRoot, 'lib/index.js')
    // F-3 (security review): `libSha256`/`executorBundleSha256` hash two files, but the
    // module the Host loads is the whole import closure — `lib/index.js` pulls six sibling
    // chunks, `cordis.patch.yml` decides which plugins the bundle layer inserts, and
    // `node_modules` supplies the runtime. Editing an imported chunk while leaving
    // `lib/index.js` byte-identical passed the old pins. So the closure is measured as one
    // Merkle root: relative path, NUL, contents, NUL, in sorted path order.
    // The bundle layer inserts several plugins, and NOT all of them are reachable from
  // `lib/index.js` — `super-agent-desk/local-operator` is a separate entry, so the approval
  // verify/schema module `lib/local-operator.js` sat outside the closure and was pinned only by
  // single-file `libSha256` (security review round 2, redundancy gap). Every plugin the layer
  // names is now a closure root, so "the entry point that is loaded" includes the ones the
  // patch file loads.
  const patchFile = join(vendorRoot, 'cordis.patch.yml')
  const patchText = existsSync(patchFile) ? readFileSync(patchFile, 'utf8') : ''
  const pluginEntries = [...patchText.matchAll(/^\s*-?\s*name:\s*(super-agent-desk[^\s#]*)\s*$/gm)]
    .map(match => match[1].replace(/^super-agent-desk\/?/, ''))
    .filter(rest => rest === '' || /^[a-z0-9-]+$/i.test(rest))
    .map(rest => join(vendorRoot, 'lib', rest === '' ? 'index.js' : `${rest}.js`))
    .filter(candidate => existsSync(candidate))
  const roots = [...new Set([join(vendorRoot, 'lib/index.js'), ...pluginEntries])]
  const closure = moduleClosure(vendorRoot, roots)
    // F-2 (security review round 2): `cordis.patch.yml` is EXECUTED content, not a document.
    // `package.json` declares `dsh.bundle.patch: ./cordis.patch.yml`, and the loader uses it to
    // decide which plugins a bundle layer inserts — so editing it changes what runs while every
    // file hash stays put. It was computed here and then never used. It is now pinned, and it is
    // folded into the closure root so one value covers both the modules and the layer that
    // loads them.
    const bundleExtras = ['cordis.patch.yml', 'package.json']
      .filter(name => existsSync(join(vendorRoot, name)))
    const closureWithExtras = [...closure, ...bundleExtras].sort()
    const info = {
      libPath,
      libSha256: sha256File(libPath),
      packageVersion: JSON.parse(readFileSync(packagePath, 'utf8')).version,
      sourcePath,
      sourceSha256: sha256File(sourcePath),
      executorDirectory,
      executorFiles: executorFiles.length,
      // The executor is a directory, not one file: `stopSubagents` lives in `background.ts`,
      // and pinning only `dsh.ts` let a change to the subagent stop path pass as "the accepted
      // Vendor" (the bundle hash caught it, but only through an untracked build artifact).
      executorSourceSha256: executorFiles.length ? closureRoot(executorFiles, vendorRoot) : null,
      executorBundleSha256: existsSync(executorBundlePath) ? sha256File(executorBundlePath) : null,
      bundleClosureFiles: closureWithExtras.length,
      bundleClosureSha256: closureRoot(closureWithExtras, vendorRoot),
      bundleClosureSample: closure.slice(0, 8),
      bundleClosureRoots: roots.map(root => relative(vendorRoot, root)).sort(),
      bundleExtras,
      // One value per extra file as well, so a report can say *which* one moved.
      bundleExtrasSha256: Object.fromEntries(bundleExtras.map(name =>
        [name, sha256File(join(vendorRoot, name))])),
      // A flat top-level alias, because the pin table is a flat {key: value} map.
      cordisPatchSha256: existsSync(join(vendorRoot, 'cordis.patch.yml'))
        ? sha256File(join(vendorRoot, 'cordis.patch.yml')) : null,
      exports: ['approvalPayload', 'ApprovalSchema', 'LocalOperatorConfigSchema', 'approvalError']
        .filter(name => typeof vendor[name] !== 'undefined'),
    }
    process.stdout.write(JSON.stringify(info))
    return
  }

  const input = JSON.parse(await readStdin())

  if (mode === 'payload') {
    process.stdout.write(JSON.stringify({ payload: vendor.approvalPayload(input.approval) }))
    return
  }

  if (mode === 'sign') {
    // The Vendor signs the canonical payload with node's own ed25519 support and encodes
    // it base64url *without* padding. Both facts come from the Vendor, not from us.
    const key = createPrivateKey(input.privateKey)
    const signature = nodeSign(null, Buffer.from(vendor.approvalPayload(input.approval)), key).toString('base64url')
    process.stdout.write(JSON.stringify({ signature }))
    return
  }

  if (mode === 'verify') {
    let parsed
    try {
      parsed = vendor.ApprovalSchema.parse(input.approval)
    } catch (error) {
      process.stdout.write(JSON.stringify({ ok: false, error: 'invalid_record', detail: String(error).slice(0, 400) }))
      return
    }
    const config = vendor.LocalOperatorConfigSchema.parse({
      spoolDir: input.spoolDir ?? '/tmp',
      publicKey: input.publicKey,
      operator: input.operator,
      ...(input.maxAuthorizationAgeSeconds ? { maxAuthorizationAgeSeconds: input.maxAuthorizationAgeSeconds } : {}),
      ...(input.clockSkewSeconds !== undefined ? { clockSkewSeconds: input.clockSkewSeconds } : {}),
    })
    const now = input.now ? new Date(input.now) : new Date()
    const error = vendor.approvalError(parsed, config, input.repository, now)
    process.stdout.write(JSON.stringify({ ok: !error, error: error ?? null }))
    return
  }

  process.stderr.write(`unknown mode: ${mode}\n`)
  process.exit(2)
}

main().catch(error => {
  process.stderr.write(`${error && error.stack ? error.stack : String(error)}\n`)
  process.exit(1)
})