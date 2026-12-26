import { existsSync } from "node:fs";
import { afterEach, describe, expect, it } from "vitest";
import { resolveBinary, run } from "../src/qbitvault.js";
import { cleanupFake, useFake } from "./helpers.js";

afterEach(cleanupFake);

// A machine with qbit-vault installed (PATH or ~/.local/bin) must never be reached by a test: the real
// `qbit-vault update` can open a confirm dialog and replace the installed binary.
describe("the suite never reaches an installed qbit-vault", () => {
	const reachable = () => {
		const found = resolveBinary(process.env, process.cwd());
		return found.ok ? existsSync(found.path) : false;
	};

	it("resolves no real binary before any test installs the fake", async () => {
		expect(reachable()).toBe(false);
		expect(await run(["grants"], { timeoutMs: 5000 })).toEqual({ kind: "not_installed" });
	});

	it("resolves none after a test used the fake and cleaned up", async () => {
		useFake({});
		cleanupFake();
		expect(reachable()).toBe(false);
		expect(await run(["grants"], { timeoutMs: 5000 })).toEqual({ kind: "not_installed" });
	});

	it("would find none even without the override: PATH and the home defaults hold no qbit-vault", () => {
		const { QBIT_VAULT_BIN: _override, ...env } = process.env;
		expect(resolveBinary(env, process.cwd())).toEqual({ ok: false, reason: "not_found" });
	});

	it("still runs the fake when a test installs it", async () => {
		const fake = useFake({ grants: { code: 0, stdout: { ok: true } } });
		expect(await run(["grants"], { timeoutMs: 5000 })).toMatchObject({ kind: "done", code: 0 });
		expect(fake.calls()).toHaveLength(1);
	});
});
