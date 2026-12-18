/**
 * Loads ShipGate's pure TypeScript engines from `src/core/` without a build
 * step and without any new dependency.
 *
 * Each file is transpiled with the repository's own `typescript`
 * devDependency (`transpileModule`: types are erased, nothing else changes)
 * and linked as CommonJS. Two consumers share this graph:
 *
 * - `loadCoreForNode()` evaluates the modules in the current Node process with
 *   the real `node:crypto`. The benchmark uses it.
 * - `bundleCoreForBrowser()` returns one self-contained IIFE for the static
 *   Playground, where `node:crypto` and `Buffer` resolve to the small pure-JS
 *   shims in `tools/playground/browser-shims.js`.
 *
 * Production code is never modified or copied by hand: both consumers run the
 * exact bytes in `src/core/*.ts`.
 */
import { existsSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { createHash } from 'node:crypto';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

const nodeRequire = createRequire(import.meta.url);

/** The engines the benchmark and the Playground call. Their imports are followed automatically. */
export const CORE_ENTRIES = Object.freeze([
  'src/core/detectors.ts',
  'src/core/secret-scanner.ts',
  'src/core/sanitizer.ts',
  'src/core/blast-radius.ts',
  'src/core/context-engine.ts',
  'src/core/findings.ts',
  'src/core/policy.ts',
]);

const REQUIRE_CALL = /\brequire\("([^"]+)"\)/g;

/**
 * Transpiles the entries and every relative module they import.
 * Returns a Map keyed by repo-relative POSIX path, in a stable order.
 */
export function collectCoreGraph(entries = CORE_ENTRIES) {
  const ts = nodeRequire('typescript');
  const modules = new Map();
  const queue = [...entries];
  while (queue.length > 0) {
    const id = queue.shift();
    if (modules.has(id)) continue;
    const file = path.join(ROOT, id);
    if (!existsSync(file)) throw new Error(`core-loader: cannot resolve ${id}`);
    const source = readFileSync(file, 'utf8');
    const result = ts.transpileModule(source, {
      fileName: id,
      reportDiagnostics: true,
      compilerOptions: {
        module: ts.ModuleKind.CommonJS,
        target: ts.ScriptTarget.ES2022,
        isolatedModules: true,
        esModuleInterop: false,
        sourceMap: false,
      },
    });
    const errors = (result.diagnostics ?? []).filter((d) => d.category === ts.DiagnosticCategory.Error);
    if (errors.length > 0) {
      const text = errors.map((d) => ts.flattenDiagnosticMessageText(d.messageText, '\n')).join('\n');
      throw new Error(`core-loader: TypeScript could not transpile ${id}:\n${text}`);
    }
    const deps = {};
    for (const match of result.outputText.matchAll(REQUIRE_CALL)) {
      const spec = match[1];
      if (spec.startsWith('.')) {
        const target = `${path.posix.normalize(path.posix.join(path.posix.dirname(id), spec))}.ts`;
        deps[spec] = target;
        queue.push(target);
      } else {
        deps[spec] = spec;
      }
    }
    modules.set(id, { source, code: result.outputText, deps });
  }
  return new Map([...modules.entries()].sort(([a], [b]) => a.localeCompare(b)));
}

/** SHA-256 over the original TypeScript sources of the graph, so a page or a report names the exact code it ran. */
export function coreSourceDigest(graph) {
  const hash = createHash('sha256');
  for (const [id, mod] of graph) hash.update(`${id}\n${mod.source}\n`);
  return hash.digest('hex');
}

const exportName = (id) => path.posix.basename(id, '.ts');

/** Evaluates the core modules in this Node process. Returns `{ 'secret-scanner': exports, ... }`. */
export function loadCoreForNode(entries = CORE_ENTRIES) {
  const graph = collectCoreGraph(entries);
  const cache = new Map();
  const load = (id) => {
    const cached = cache.get(id);
    if (cached) return cached.exports;
    const mod = graph.get(id);
    const module = { exports: {} };
    cache.set(id, module);
    const wrapper = vm.runInThisContext(`(function (exports, require, module) {\n${mod.code}\n})`, {
      filename: path.join(ROOT, id),
    });
    const localRequire = (spec) => {
      const target = mod.deps[spec];
      return graph.has(target) ? load(target) : nodeRequire(target);
    };
    wrapper(module.exports, localRequire, module);
    return module.exports;
  };
  const core = {};
  for (const id of entries) core[exportName(id)] = load(id);
  return { core, graph, digest: coreSourceDigest(graph) };
}

/**
 * One self-contained IIFE expression that evaluates to `{ 'secret-scanner': exports, ... }`.
 * `shimSource` must define `__shimModules` (keyed by bare specifier such as `node:crypto`) and `__BufferShim`.
 */
export function bundleCoreForBrowser(shimSource, entries = CORE_ENTRIES) {
  const graph = collectCoreGraph(entries);
  const defs = [...graph.entries()]
    .map(
      ([id, mod]) =>
        `${JSON.stringify(id)}: { deps: ${JSON.stringify(mod.deps)}, fn: function (exports, require, module, Buffer) {\n${mod.code}\n} }`,
    )
    .join(',\n');
  const exportsMap = entries.map((id) => `${JSON.stringify(exportName(id))}: __load(${JSON.stringify(id)})`).join(',\n    ');
  const code = `(function () {
  'use strict';
${shimSource}
  var __defs = {
${defs}
  };
  var __cache = {};
  function __load(id) {
    if (__cache[id]) return __cache[id].exports;
    var def = __defs[id];
    if (!def) throw new Error('ShipGate core bundle: unknown module ' + id);
    var module = { exports: {} };
    __cache[id] = module;
    def.fn(module.exports, function (spec) {
      var target = def.deps[spec];
      if (__defs[target]) return __load(target);
      if (__shimModules[target]) return __shimModules[target];
      throw new Error('ShipGate core bundle: no shim for ' + spec);
    }, module, __BufferShim);
    return module.exports;
  }
  return {
    ${exportsMap}
  };
})()`;
  return { code, graph, digest: coreSourceDigest(graph) };
}
