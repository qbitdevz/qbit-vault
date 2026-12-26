import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { USAGE } from "../src/messages.js";
import { OUTDATED_FOOTER, createStatusRefresher } from "../src/status.js";
import { cleanupFake, err, everythingShown, FIXTURE, mockCtx, mockPi, ok, useFake } from "./helpers.js";
import { OUTDATED_BINARY, NOT_INSTALLED } from "../src/messages.js";

afterEach(cleanupFake);

const AVAILABLE = "🔐 qbit-vault v1.16.2 available: /vault update";
const checkBody = {
	current: "v1.16.1",
	latest: "v1.16.2",
	update_available: true,
	checked_at: "2026-12-26T10:00:00Z",
	url: "https://github.com/qbitdevz/qbit-vault/releases/tag/v1.16.2",
};
const emptyGrants = ok({ ok: true, grants: [] });
const CHECK_ARGV = ["update", "--check", "--json", "--cached"];

const updateCalls = (fake: ReturnType<typeof useFake>) => fake.calls().filter((c) => c.argv[0] === "update");
const footers = (ui: ReturnType<typeof mockCtx>["ui"]) => ui.setStatus.mock.calls.map((c) => c[1]);
const settle = (ms = 250) => new Promise((r) => setTimeout(r, ms));

/** A session start, then waits until the binary was asked about the update and its answer was handled. */
async function startSession(canned: Parameters<typeof useFake>[0], env: Record<string, string> = {}) {
	const fake = useFake({ grants: emptyGrants, ...canned }, env);
	const harness = mockPi();
	const shown = mockCtx();
	await harness.emit("session_start", {}, shown.ctx);
	await vi.waitFor(() => expect(updateCalls(fake).length).toBeGreaterThan(0));
	await settle();
	return { fake, harness, ...shown };
}

const nothingForTheModel = (pi: ReturnType<typeof mockPi>["pi"]) => {
	expect(pi.sendMessage).not.toHaveBeenCalled();
	expect(pi.sendUserMessage).not.toHaveBeenCalled();
	expect(pi.appendEntry).not.toHaveBeenCalled();
};

describe("update-notice S6: a new release in the footer and one notify", () => {
	it("asks the binary at session start with the cached check", async () => {
		const { fake } = await startSession({ update: ok(checkBody) });
		expect(updateCalls(fake).map((c) => c.argv)).toEqual([CHECK_ARGV]);
	});

	it("shows the footer and notifies once per session, nothing to the model", async () => {
		const fake = useFake({ grants: emptyGrants, update: ok(checkBody) });
		const harness = mockPi();
		const { ctx, ui, views } = mockCtx();
		await harness.emit("session_start", {}, ctx);
		await vi.waitFor(() => expect(footers(ui).at(-1)).toBe(`🔐 vault · ${AVAILABLE}`));
		await harness.emit("session_start", {}, ctx);
		await vi.waitFor(() => expect(updateCalls(fake)).toHaveLength(2));
		await settle();
		expect(footers(ui).at(-1)).toBe(`🔐 vault · ${AVAILABLE}`);
		expect(ui.notify.mock.calls).toEqual([[AVAILABLE, "info"]]);
		nothingForTheModel(harness.pi);
		expect(everythingShown(ui, views)).not.toContain(FIXTURE);
	});

	it("keeps the vault state in the footer next to the notice", async () => {
		const { ui } = await startSession({ update: ok(checkBody), grants: ok({ ok: true, grants: [{ name: "A", session: null }] }) });
		expect(footers(ui).at(-1)).toBe(`🔐 1 grant · ${AVAILABLE}`);
	});

	it("shows the notice next to a locked vault too", async () => {
		const { ui } = await startSession({ update: ok(checkBody), grants: err("vault_locked", "locked", 4) });
		expect(footers(ui).at(-1)).toBe(`🔒 locked · ${AVAILABLE}`);
	});

	it("takes the footer back when a later check says there is nothing newer", async () => {
		useFake({ grants: emptyGrants, update: ok(checkBody) });
		const harness = mockPi();
		const { ctx, ui } = mockCtx();
		await harness.emit("session_start", {}, ctx);
		await vi.waitFor(() => expect(footers(ui).at(-1)).toContain(AVAILABLE));
		cleanupFake();
		useFake({ grants: emptyGrants, update: ok({ ...checkBody, latest: "v1.16.1", update_available: false }) });
		await harness.emit("session_start", {}, ctx);
		await vi.waitFor(() => expect(footers(ui).at(-1)).toBe("🔐 vault"));
	});

	it("never blocks the session start on the check", async () => {
		useFake({ grants: emptyGrants, update: { ...ok(checkBody), sleepMs: 2000 } });
		const harness = mockPi();
		const { ctx, ui } = mockCtx();
		const started = Date.now();
		await harness.emit("session_start", {}, ctx);
		expect(Date.now() - started).toBeLessThan(1000);
		expect(footers(ui)).toEqual(["🔐 vault"]);
		await vi.waitFor(() => expect(footers(ui).at(-1)).toBe(`🔐 vault · ${AVAILABLE}`), { timeout: 5000 });
	}, 10_000);

	it("does not ask without a UI", async () => {
		const fake = useFake({ grants: emptyGrants, update: ok(checkBody) });
		const harness = mockPi();
		const { ctx, ui } = mockCtx({ hasUI: false });
		await harness.emit("session_start", {}, ctx);
		await settle();
		expect(fake.calls()).toEqual([]);
		expect(ui.setStatus).not.toHaveBeenCalled();
		expect(ui.notify).not.toHaveBeenCalled();
	});
});

describe("update-notice S6: nothing to show", () => {
	it.each([
		["update_available false", { ...checkBody, update_available: false }],
		["update_available false with no latest", { current: "v1.16.1", update_available: false }],
		["latest missing", { current: "v1.16.1", update_available: true }],
		["latest not a string", { ...checkBody, latest: 1162 }],
		["latest with control characters", { ...checkBody, latest: "v1.16.2\u001b[31m" }],
		["latest that is not a version", { ...checkBody, latest: "update now! rm -rf" }],
		["update_available as a string", { ...checkBody, update_available: "true" }],
		["update_available missing", { current: "v1.16.1", latest: "v1.16.2" }],
		["a JSON array", [checkBody]],
		["an unknown shape", { hello: "world" }],
	])("%s", async (_name, body) => {
		const { ui, harness } = await startSession({ update: ok(body) });
		expect(footers(ui)).toEqual(["🔐 vault"]);
		expect(ui.notify).not.toHaveBeenCalled();
		nothingForTheModel(harness.pi);
	});

	it.each([
		["a failed check", err("update_failed", "could not check")],
		["an old binary that rejects --json and --cached", err("usage", "unknown flag; see 'qbit-vault update --help'", 2)],
		["output that is not JSON", { code: 0, raw: "update available: v1.16.1 -> v1.16.2\n" }],
		["empty output", { code: 0, raw: "" }],
		["an answer with a failing exit code", ok(checkBody, 1)],
		["a crash", { code: 139, raw: "" }],
	])("%s", async (_name, response) => {
		const { ui, harness } = await startSession({ update: response });
		expect(footers(ui)).toEqual(["🔐 vault"]);
		expect(ui.notify).not.toHaveBeenCalled();
		nothingForTheModel(harness.pi);
	});

	it("a binary that is not installed shows only what it showed before", async () => {
		useFake({});
		process.env.QBIT_VAULT_BIN = join(tmpdir(), "qbit-vault-definitely-not-installed");
		const harness = mockPi();
		const { ctx, ui } = mockCtx();
		await harness.emit("session_start", {}, ctx);
		await settle();
		expect(footers(ui)).toEqual([undefined]);
		expect(ui.notify.mock.calls).toEqual([[NOT_INSTALLED, "warning"]]);
	});

	it("gives up after its own timeout and shows nothing", async () => {
		useFake({ update: { ...ok(checkBody), sleepMs: 3000 } });
		const status = createStatusRefresher({ updateTimeoutMs: 200 });
		const { ctx, ui } = mockCtx();
		const started = Date.now();
		await status.checkUpdate(ctx as any);
		expect(Date.now() - started).toBeLessThan(2000);
		await settle();
		expect(ui.setStatus).not.toHaveBeenCalled();
		expect(ui.notify).not.toHaveBeenCalled();
	}, 10_000);

	it("a timeout of the real session does not break the footer", async () => {
		useFake({ grants: emptyGrants, update: { ...ok(checkBody), sleepMs: 3000 } });
		const status = createStatusRefresher({ updateTimeoutMs: 200 });
		const { ctx, ui } = mockCtx();
		await status.checkUpdate(ctx as any);
		await status.refresh(ctx as any, { announce: true });
		expect(footers(ui)).toEqual(["🔐 vault"]);
	}, 10_000);
});

describe("update-notice S6: no new-release notice without a vault", () => {
	it.each([
		["not initialized", err("not_initialized", "no vault here; run 'qbit-vault init'")],
		["a grants call that fails", err("internal", "boom", 1)],
	])("%s: no footer, no notify", async (_name, grants) => {
		const { ui, harness } = await startSession({ grants, update: ok(checkBody) });
		expect(footers(ui).length).toBeGreaterThan(0);
		expect(footers(ui).every((f) => f === undefined)).toBe(true);
		expect(ui.notify).not.toHaveBeenCalled();
		nothingForTheModel(harness.pi);
	});

	it("shows it once a vault exists, and notifies then", async () => {
		useFake({ grants: err("not_initialized", "no vault here; run 'qbit-vault init'"), update: ok(checkBody) });
		const status = createStatusRefresher();
		const { ctx, ui } = mockCtx();
		await status.refresh(ctx as any);
		await status.checkUpdate(ctx as any);
		expect(footers(ui).every((f) => f === undefined)).toBe(true);
		expect(ui.notify).not.toHaveBeenCalled();
		cleanupFake();
		useFake({ grants: emptyGrants, update: ok(checkBody) });
		await status.refresh(ctx as any);
		expect(footers(ui).at(-1)).toBe(`🔐 vault · ${AVAILABLE}`);
		expect(ui.notify.mock.calls).toEqual([[AVAILABLE, "info"]]);
	});
});

describe("update-notice S6: a failed check keeps the release already found", () => {
	it.each([
		["a failed check", err("update_failed", "could not check")],
		["an old binary that rejects --cached", err("usage", "unknown flag; see 'qbit-vault update --help'", 2)],
		["output that is not JSON", { code: 0, raw: "garbage" }],
		["empty output", { code: 0, raw: "" }],
		["an answer with a failing exit code", ok(checkBody, 1)],
		["an unknown shape", ok({ hello: "world" })],
		["update_available true with an unreadable latest", ok({ ...checkBody, latest: "update now!" })],
	])("%s", async (_name, response) => {
		useFake({ grants: emptyGrants, update: ok(checkBody) });
		const harness = mockPi();
		const { ctx, ui } = mockCtx();
		await harness.emit("session_start", {}, ctx);
		await vi.waitFor(() => expect(footers(ui).at(-1)).toBe(`🔐 vault · ${AVAILABLE}`));
		cleanupFake();
		const before = footers(ui).length;
		const second = useFake({ grants: emptyGrants, update: response });
		await harness.emit("session_start", {}, ctx);
		await vi.waitFor(() => expect(updateCalls(second)).toHaveLength(1));
		await settle();
		expect(footers(ui).at(-1)).toBe(`🔐 vault · ${AVAILABLE}`);
		expect(footers(ui).slice(before).every((f) => String(f).includes(AVAILABLE))).toBe(true); // never dropped, not even for a moment
		expect(ui.notify.mock.calls).toEqual([[AVAILABLE, "info"]]);
	});

	it("a timed-out check keeps it too", async () => {
		useFake({ grants: emptyGrants, update: ok(checkBody) });
		const status = createStatusRefresher({ updateTimeoutMs: 200 });
		const { ctx, ui } = mockCtx();
		await status.refresh(ctx as any);
		await status.checkUpdate(ctx as any);
		expect(footers(ui).at(-1)).toBe(`🔐 vault · ${AVAILABLE}`);
		cleanupFake();
		useFake({ grants: emptyGrants, update: { ...ok(checkBody), sleepMs: 3000 } });
		await status.checkUpdate(ctx as any);
		await status.refresh(ctx as any);
		expect(footers(ui).at(-1)).toBe(`🔐 vault · ${AVAILABLE}`);
		expect(ui.notify.mock.calls).toEqual([[AVAILABLE, "info"]]);
	}, 10_000);

	it("only a successful nothing-newer answer clears it", async () => {
		useFake({ grants: emptyGrants, update: ok(checkBody) });
		const status = createStatusRefresher();
		const { ctx, ui } = mockCtx();
		await status.refresh(ctx as any);
		await status.checkUpdate(ctx as any);
		cleanupFake();
		useFake({ grants: emptyGrants, update: err("update_failed", "could not check") });
		await status.checkUpdate(ctx as any);
		expect(footers(ui).at(-1)).toBe(`🔐 vault · ${AVAILABLE}`);
		cleanupFake();
		useFake({ grants: emptyGrants, update: ok({ ...checkBody, latest: "v1.16.1", update_available: false }) });
		await status.checkUpdate(ctx as any);
		expect(footers(ui).at(-1)).toBe("🔐 vault");
	});
});

describe("update-notice S6: the outdated-binary footer keeps priority", () => {
	it("shows only the outdated footer and its notice, never the new release", async () => {
		const { ui } = await startSession({
			grants: err("usage", "unknown flag; see 'qbit-vault grants --help'", 2),
			update: ok(checkBody),
		});
		expect(new Set(footers(ui))).toEqual(new Set([OUTDATED_FOOTER]));
		expect(ui.notify.mock.calls).toEqual([[OUTDATED_BINARY, "warning"]]);
	});

	it("keeps it when the check answers last", async () => {
		const { ui } = await startSession({
			grants: err("usage", "unknown flag; see 'qbit-vault grants --help'", 2),
			update: { ...ok(checkBody), sleepMs: 500 },
		});
		await settle(800);
		expect(new Set(footers(ui))).toEqual(new Set([OUTDATED_FOOTER]));
		expect(ui.notify.mock.calls).toEqual([[OUTDATED_BINARY, "warning"]]);
	});

	it("keeps it when the check answers first", async () => {
		const { ui } = await startSession({
			grants: { ...err("usage", "unknown flag; see 'qbit-vault grants --help'", 2), sleepMs: 500 },
			update: ok(checkBody),
		});
		await settle(800);
		expect(new Set(footers(ui))).toEqual(new Set([OUTDATED_FOOTER]));
		expect(ui.notify.mock.calls).toEqual([[OUTDATED_BINARY, "warning"]]);
	});
});

describe("update-notice S6: /vault update", () => {
	async function runUpdate(canned: Parameters<typeof useFake>[0], args = "update") {
		const fake = useFake({ grants: emptyGrants, ...canned });
		const harness = mockPi();
		const shown = mockCtx();
		await harness.command().handler(args, shown.ctx);
		return { fake, harness, ...shown };
	}

	it("is registered, described and completed", () => {
		useFake({});
		const command = mockPi().command();
		expect(command.description).toBe("QBit Vault: list, set, rm, revoke, audit, doctor, update");
		expect(command.getArgumentCompletions("up").map((i: { value: string }) => i.value)).toEqual(["update"]);
		expect(USAGE).toContain("update");
	});

	it("runs qbit-vault update and tells the user to restart on success", async () => {
		const { fake, ui, harness } = await runUpdate({
			update: ok({ ok: true, current: "v1.16.1", latest: "v1.16.2", update_available: true, updated: true }),
		});
		expect(fake.calls().filter((c) => c.argv[0] === "update")).toEqual([{ argv: ["update", "--json"], stdin: "" }]);
		expect(ui.notify.mock.calls).toEqual([
			["updated qbit-vault v1.16.1 -> v1.16.2; restart Gentle Shell so it loads the new version", "info"],
		]);
		nothingForTheModel(harness.pi);
	});

	it("drops the new-release footer after a successful update", async () => {
		useFake({
			grants: emptyGrants,
			update: ok(checkBody),
		});
		const harness = mockPi();
		const { ctx, ui } = mockCtx();
		await harness.emit("session_start", {}, ctx);
		await vi.waitFor(() => expect(footers(ui).at(-1)).toContain(AVAILABLE));
		cleanupFake();
		useFake({
			grants: emptyGrants,
			update: ok({ ok: true, current: "v1.16.1", latest: "v1.16.2", update_available: true, updated: true }),
		});
		await harness.command().handler("update", ctx);
		expect(footers(ui).at(-1)).toBe("🔐 vault");
	});

	it.each([
		["current with a control character", { current: "v1.16.1\u001b[31m", latest: "v1.16.2" }],
		["latest that is not a version", { current: "v1.16.1", latest: "update now! rm -rf" }],
		["no current or latest", {}],
	])("still asks for a restart and drops the new-release footer when the versions are unreadable (%s)", async (_name, versions) => {
		useFake({ grants: emptyGrants, update: ok(checkBody) });
		const harness = mockPi();
		const { ctx, ui } = mockCtx();
		await harness.emit("session_start", {}, ctx);
		await vi.waitFor(() => expect(footers(ui).at(-1)).toContain(AVAILABLE));
		cleanupFake();
		useFake({ grants: emptyGrants, update: ok({ ok: true, update_available: true, updated: true, ...versions }) });
		ui.notify.mockClear();
		await harness.command().handler("update", ctx);
		expect(ui.notify.mock.calls).toEqual([["updated qbit-vault; restart Gentle Shell so it loads the new version", "info"]]);
		expect(footers(ui).at(-1)).toBe("🔐 vault");
		expect(JSON.stringify(ui.notify.mock.calls)).not.toMatch(/rm -rf|u001b|\\x1b/);
		nothingForTheModel(harness.pi);
	});

	it("says it is up to date", async () => {
		const { ui } = await runUpdate({ update: ok({ ok: true, current: "v1.16.2", latest: "v1.16.2", update_available: false }) });
		expect(ui.notify.mock.calls).toEqual([["qbit-vault v1.16.2 is up to date", "info"]]);
	});

	it("reports a declined confirmation as a warning, not an error", async () => {
		const { ui } = await runUpdate({ update: err("cancelled", "cancelled") });
		expect(ui.notify.mock.calls).toEqual([["update declined; nothing was changed", "warning"]]);
	});

	it("reports the binary's own message when it fails", async () => {
		const { ui } = await runUpdate({
			update: err("update_failed", "cannot replace /usr/local/bin/qbit-vault: re-run the install command"),
		});
		expect(ui.notify.mock.calls).toEqual([
			["cannot replace /usr/local/bin/qbit-vault: re-run the install command", "error"],
		]);
	});

	it("reports a build that is not a release with the binary's message", async () => {
		const { ui } = await runUpdate({ update: err("usage", "this build is not a release; install with the one-line installer", 2) });
		expect(ui.notify.mock.calls).toEqual([["this build is not a release; install with the one-line installer", "error"]]);
	});

	it("reports a session with no prompt backend with the binary's message", async () => {
		const { ui } = await runUpdate({ update: err("not_model_callable", "this command is for the user", 3) });
		expect(ui.notify.mock.calls).toEqual([["this command is for the user", "error"]]);
	});

	it("reports an answer it cannot read without inventing a success", async () => {
		const { ui } = await runUpdate({ update: ok({ ok: true }) });
		expect(ui.notify).toHaveBeenCalledTimes(1);
		expect(ui.notify.mock.calls[0]?.[0]).not.toMatch(/updated|up to date/);
	});

	it("reports a missing binary", async () => {
		useFake({});
		process.env.QBIT_VAULT_BIN = join(tmpdir(), "qbit-vault-definitely-not-installed");
		const harness = mockPi();
		const { ctx, ui } = mockCtx();
		await harness.command().handler("update", ctx);
		expect(ui.notify.mock.calls).toEqual([[NOT_INSTALLED, "error"]]);
	});

	it("takes no arguments", async () => {
		const { fake, ui } = await runUpdate({}, "update --check");
		expect(ui.notify.mock.calls).toEqual([[USAGE, "info"]]);
		expect(fake.calls()).toEqual([]);
	});

	it("adds no dialog of its own and sends nothing to the model", async () => {
		const { ui, harness, views } = await runUpdate({
			update: ok({ ok: true, current: "v1.16.1", latest: "v1.16.2", update_available: true, updated: true }),
		});
		expect(ui.select).not.toHaveBeenCalled();
		expect(ui.input).not.toHaveBeenCalled();
		expect(ui.custom).not.toHaveBeenCalled();
		nothingForTheModel(harness.pi);
		expect(everythingShown(ui, views)).not.toContain(FIXTURE);
	});
});
