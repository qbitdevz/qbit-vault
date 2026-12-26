import { describe, expect, it } from "vitest";
import { BIN_ENV as EXTENSION_BIN_ENV } from "../src/qbitvault.js";
import { BIN_ENV, FAKE_BINARY, installedBinary } from "./isolation.js";

// The afterEach guard of test/setup.ts: a test whose environment would run a real binary fails.
describe("installedBinary (the hermeticity guard)", () => {
	const cwd = process.cwd();

	it("reads the same variable the extension reads", () => {
		expect(BIN_ENV).toBe(EXTENSION_BIN_ENV);
	});

	it("finds nothing in the isolated environment", async () => {
		expect(await installedBinary(process.env, cwd)).toBeUndefined();
	});

	it("accepts the fake", async () => {
		expect(await installedBinary({ ...process.env, [BIN_ENV]: FAKE_BINARY }, cwd)).toBeUndefined();
	});

	it("reports an existing executable that is not the fake", async () => {
		expect(await installedBinary({ ...process.env, [BIN_ENV]: process.execPath }, cwd)).toBe(process.execPath);
	});

	it("ignores an override that names nothing", async () => {
		expect(await installedBinary({ ...process.env, [BIN_ENV]: "/no/such/qbit-vault" }, cwd)).toBeUndefined();
	});
});
