import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import { globSync } from 'glob';
import { describe, expect, test } from 'vitest';
import pkg from '../package.json';

const repositoryRoot = fileURLToPath(new URL('..', import.meta.url));

describe('runtime and CLI package boundary', () => {
  test('runtime source has no CLI or ambient Node dependencies', () => {
    const runtimeFiles = globSync('src/**/*.ts', {
      cwd: repositoryRoot,
      ignore: ['src/cli/**'],
      absolute: true,
    });

    for (const file of runtimeFiles) {
      const source = readFileSync(file, 'utf8');
      expect(source).not.toMatch(/(?:from|import\()\s*['"][^'"]*\/cli(?:\/|['"])/);
      expect(source).not.toMatch(/node:(?:fs|path|process)/);
      expect(source).not.toContain('process.env');
      expect(source).not.toMatch(/from\s*['"]dotenv['"]/);
    }
  });

  test('runtime ESM bundle excludes CLI and environment handling', async () => {
    const result = await build({
      entryPoints: [new URL('../src/index.ts', import.meta.url).pathname],
      bundle: true,
      format: 'esm',
      platform: 'browser',
      write: false,
      minify: true,
      define: {
        'process.env.NODE_ENV': '"production"',
        global: 'globalThis',
      },
    });
    const output = result.outputFiles?.[0]?.text ?? '';

    expect(output).not.toContain('DID_VERIFICATION_METHODS');
    expect(output).not.toContain('process.argv');
    expect(output).not.toContain('node:fs');
    expect(output).not.toContain('node:path');
  });

  test('browser bundlers resolve the tree-shakable ESM build', () => {
    expect(pkg.exports['.'].browser).toBe(pkg.exports['.'].import);
    expect(pkg.sideEffects).toBe(false);
  });

  test('CLI bundle remains an independent entry point', async () => {
    const result = await build({
      entryPoints: [new URL('../src/cli/index.ts', import.meta.url).pathname],
      bundle: true,
      format: 'esm',
      platform: 'node',
      write: false,
    });
    const output = result.outputFiles?.[0]?.text ?? '';

    expect(output).toContain('DID_VERIFICATION_METHODS');
    expect(output).toContain('process.argv');
  });

  test('a bundler keeps the default verifier curve code out of the first load', async () => {
    const result = await build({
      stdin: {
        contents: "import { resolveDIDFromLog } from './src/index.ts'; console.log(resolveDIDFromLog);",
        resolveDir: repositoryRoot,
      },
      bundle: true,
      splitting: true,
      format: 'esm',
      platform: 'browser',
      outdir: 'out',
      write: false,
      metafile: true,
    });
    const { outputs } = result.metafile;
    const firstLoad = new Set<string>();
    const visit = (file: string) => {
      if (firstLoad.has(file)) return;
      firstLoad.add(file);
      for (const imported of outputs[file].imports) {
        if (imported.kind === 'import-statement') visit(imported.path);
      }
    };
    visit(Object.keys(outputs).find((file) => outputs[file].entryPoint)!);
    const carriesCurves = (file: string) =>
      Object.keys(outputs[file].inputs).some((input) => input.includes('@noble/curves'));

    expect([...firstLoad].some(carriesCurves)).toBe(false);
    expect(Object.keys(outputs).some((file) => !firstLoad.has(file) && carriesCurves(file))).toBe(true);
  });
});
