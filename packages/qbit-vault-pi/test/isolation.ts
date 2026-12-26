import { existsSync, mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Keeps every test away from a qbit-vault installed on the machine running the suite: the real `qbit-vault update`
 * can open a confirm dialog and replace the installed binary. Applied before each test (test/setup.ts):
 *  - QBIT_VAULT_BIN names a file that cannot exist, so an override never falls back to PATH or the home defaults;
 *  - HOME, USERPROFILE and LOCALAPPDATA are an empty temp directory, which empties the installers' default locations;
 *  - PATH loses every directory that holds a qbit-vault.
 * A test that needs a binary installs the fake (`useFake`), which sets QBIT_VAULT_BIN again.
 */
// Not imported from src/qbitvault.js (a test file's vi.mock must see that module first, so the setup file never loads it
// eagerly); a test pins that this is the name the extension reads.
export const BIN_ENV = "QBIT_VAULT_BIN";
const here = dirname(fileURLToPath(import.meta.url));
export const FAKE_BINARY = join(here, "fake-qbit-vault.mjs");

let home: string | undefined;
let nowhere: string | undefined;

const isFile = (file: string): boolean => {
	try {
		return statSync(file).isFile();
	} catch {
		return false;
	}
};

const holdsBinary = (dir: string): boolean => ["qbit-vault", "qbit-vault.exe", "qbit-vault.com", "qbit-vault.cmd", "qbit-vault.bat"].some((n) => isFile(join(dir, n)));

export function isolateEnvironment(): void {
	home ??= mkdtempSync(join(tmpdir(), "qvpi-home-"));
	nowhere ??= join(home, "no-binary", "qbit-vault");
	process.env[BIN_ENV] = nowhere;
	process.env.HOME = home;
	process.env.USERPROFILE = home;
	process.env.LOCALAPPDATA = home;
	for (const key of ["PATH", "Path"]) {
		const value = process.env[key];
		if (value !== undefined) process.env[key] = value.split(delimiter).filter((dir) => dir === "" || !holdsBinary(dir)).join(delimiter);
	}
}

export function removeIsolation(): void {
	if (home) rmSync(home, { recursive: true, force: true });
	home = undefined;
	nowhere = undefined;
}

/** The path of an existing qbit-vault the environment would run, other than the fake; undefined when there is none. */
export async function installedBinary(env: NodeJS.ProcessEnv, cwd: string): Promise<string | undefined> {
	const { resolveBinary } = await import("../src/qbitvault.js");
	const found = resolveBinary(env, cwd);
	if (!found.ok || !existsSync(found.path)) return undefined;
	return resolve(found.path) === resolve(FAKE_BINARY) ? undefined : found.path;
}
