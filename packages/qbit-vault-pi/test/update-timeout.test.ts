import { afterEach, describe, expect, it, vi } from "vitest";
import { createVaultHandler } from "../src/commands.js";
import * as qbitvault from "../src/qbitvault.js";
import { createStatusRefresher } from "../src/status.js";
import { mockCtx } from "./helpers.js";

// Records the options each call gets; the real function still runs (there is no binary here: not installed).
vi.mock("../src/qbitvault.js", async (importOriginal) => {
	const actual = await importOriginal<typeof import("../src/qbitvault.js")>();
	return { ...actual, runJson: vi.fn(actual.runJson), run: vi.fn(actual.run) };
});

afterEach(() => vi.clearAllMocks());

describe("update-notice S6: timeouts", () => {
	it("/vault update waits as long as the other dialog commands (10 minutes), for the binary's one confirm dialog", async () => {
		const { ctx } = mockCtx();
		await createVaultHandler(createStatusRefresher())("update", ctx as any);
		const call = vi.mocked(qbitvault.runJson).mock.calls.find(([args]) => args[0] === "update");
		expect(call?.[0]).toEqual(["update"]);
		expect(call?.[1].timeoutMs).toBe(10 * 60_000);
	});

	it("the session-start check has its own 10 s timeout", async () => {
		const { ctx } = mockCtx();
		await createStatusRefresher().checkUpdate(ctx as any);
		const call = vi.mocked(qbitvault.run).mock.calls.find(([args]) => args[0] === "update");
		expect(call?.[0]).toEqual(["update", "--check", "--json", "--cached"]);
		expect(call?.[1].timeoutMs).toBe(10_000);
	});
});
