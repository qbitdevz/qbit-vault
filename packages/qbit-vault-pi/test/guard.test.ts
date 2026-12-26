import { spawn } from "node:child_process";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createGuard, GUARD_TIMEOUT_MS, resetUnlockSupport } from "../src/guard.js";
import { cleanupFake, everythingShown, FIXTURE, mockCtx, mockPi, ok, useFake } from "./helpers.js";

// A pass-through spy: "not spawned" is checked right after the handler returns.
vi.mock("node:child_process", async (importOriginal) => {
	const actual = await importOriginal<typeof import("node:child_process")>();
	return { ...actual, spawn: vi.fn(actual.spawn) };
});

afterEach(() => {
	resetUnlockSupport();
	cleanupFake();
	vi.mocked(spawn).mockClear();
});

const REDACT = { hook: { mode: "redact" as const } };
const none = { hook: { raw: "" } };
const withheld = (reason: string) => `output withheld: qbit-vault could not check it for secrets (${reason})`;
const unchecked = (reason: string) => `qbit-vault could not check this edit for secrets (${reason})`;
const DENY =
	"This edit would write the value of the stored secret API_KEY to a file, so qbit-vault blocked it. Give the value to the command that needs it with secret_exec instead.";
const text = (t: string) => ({ type: "text", text: t });
const image = { type: "image", data: "aGk=", mimeType: "image/png" };

function resultEvent(toolName: string, content: unknown[], extra: Record<string, unknown> = {}) {
	return { type: "tool_result", toolCallId: "c1", toolName, input: {}, content, isError: false, ...extra };
}
const callEvent = (toolName: string, input: unknown) => ({ type: "tool_call", toolCallId: "c1", toolName, input });

describe("S2 (agent-guidance): the guard waits for the unlock dialog a hook may open", () => {
	it("gives the binary 180 s, above the 150 s it spends on the dialog", () => {
		expect(GUARD_TIMEOUT_MS).toBe(180_000);
		expect(GUARD_TIMEOUT_MS).toBeGreaterThan(150_000);
	});
});

describe("S6 tool_result guard: which tools and which subcommand", () => {
	it.each([
		["bash", "post-bash"],
		["powershell", "post-bash"],
		["read", "post-read"],
		["grep", "post-read"],
		["find", "post-read"],
		["ls", "post-read"],
	])("%s is checked with hook %s --host pi", async (tool, sub) => {
		const fake = useFake(REDACT);
		const pi = mockPi();
		const { ctx } = mockCtx();
		await pi.emit("tool_result", resultEvent(tool, [text(`k=${FIXTURE}`)]), ctx);
		const calls = fake.calls();
		expect(calls).toHaveLength(1);
		expect(calls[0]!.argv).toEqual(["hook", sub, "--host", "pi", "--unlock"]);
	});

	it.each(["edit", "write", "mcp__other__thing", "custom"])("%s is not checked", async (tool) => {
		const fake = useFake(REDACT);
		const pi = mockPi();
		const { ctx } = mockCtx();
		expect(await pi.emit("tool_result", resultEvent(tool, [text(`k=${FIXTURE}`)]), ctx)).toBeUndefined();
		expect(fake.calls()).toEqual([]);
		expect(vi.mocked(spawn)).not.toHaveBeenCalled();
	});

	it("does not spawn for a result with nothing to check", async () => {
		useFake(REDACT);
		const pi = mockPi();
		const { ctx } = mockCtx();
		expect(await pi.emit("tool_result", resultEvent("bash", [image]), ctx)).toBeUndefined();
		expect(await pi.emit("tool_result", resultEvent("bash", [text("")]), ctx)).toBeUndefined();
		expect(vi.mocked(spawn)).not.toHaveBeenCalled();
	});
});

describe("S6 tool_result guard: the answer", () => {
	it("replaces the text with the redacted text, keeps images, drops structuredContent, value only on stdin", async () => {
		const fake = useFake(REDACT);
		const pi = mockPi();
		const { ctx, ui, views } = mockCtx();
		const result = await pi.emit(
			"tool_result",
			resultEvent("bash", [text(`k=${FIXTURE}\n`), image], {
				structuredContent: { output: `k=${FIXTURE}\n`, exit_code: 0 },
			}),
			ctx,
		);
		expect(result).toEqual({ content: [text("k=[REDACTED:API_KEY]\n"), image] });
		expect("structuredContent" in result).toBe(false);

		const [call] = fake.calls();
		expect(call!.argv.join(" ")).not.toContain(FIXTURE);
		const sent = JSON.parse(call!.stdin);
		expect(sent).toMatchObject({ hook_event_name: "PostToolUse", tool_name: "bash", cwd: ctx.cwd });
		expect(call!.stdin).toContain(FIXTURE); // the value goes over stdin, nowhere else

		expect(JSON.stringify(result)).not.toContain(FIXTURE);
		expect(everythingShown(ui, views)).not.toContain(FIXTURE);
		expect(pi.pi.sendMessage).not.toHaveBeenCalled();
		expect(pi.pi.sendUserMessage).not.toHaveBeenCalled();
		expect(pi.pi.appendEntry).not.toHaveBeenCalled();
	});

	it("redacts a value that is only in structuredContent and still drops that copy", async () => {
		useFake(REDACT);
		const pi = mockPi();
		const { ctx } = mockCtx();
		const result = await pi.emit(
			"tool_result",
			resultEvent("bash", [text("tail only")], { structuredContent: { output: `head ${FIXTURE}` } }),
			ctx,
		);
		expect(result).toEqual({ content: [text("tail only")] });
		expect(JSON.stringify(result)).not.toContain(FIXTURE);
	});

	it("leaves a clean result unchanged", async () => {
		useFake(none);
		const pi = mockPi();
		const { ctx } = mockCtx();
		expect(await pi.emit("tool_result", resultEvent("grep", [text("all good")], { structuredContent: { a: 1 } }), ctx)).toBeUndefined();
	});

	it("passes when qbit-vault is not installed", async () => {
		useFake(REDACT);
		process.env.QBIT_VAULT_BIN = process.platform === "win32" ? "C:\\no\\such\\qbit-vault.exe" : "/no/such/qbit-vault";
		const pi = mockPi();
		const { ctx } = mockCtx();
		expect(await pi.emit("tool_result", resultEvent("bash", [text(`k=${FIXTURE}`)]), ctx)).toBeUndefined();
	});

	it("shows the withheld text the binary answers (locked vault) and drops structuredContent", async () => {
		const answer = {
			hookSpecificOutput: { hookEventName: "PostToolUse", updatedToolOutput: { stdout: withheld("vault locked"), structuredContent: { output: "" } } },
		};
		useFake({ hook: { stdout: answer } });
		const pi = mockPi();
		const { ctx } = mockCtx();
		const result = await pi.emit(
			"tool_result",
			resultEvent("bash", [text(`k=${FIXTURE}`), text("more")], { structuredContent: { output: FIXTURE } }),
			ctx,
		);
		expect(result).toEqual({ content: [text(withheld("vault locked"))] });
	});

	it.each([
		["a crash with no output", { hook: { code: 3, raw: "" } }, "internal error"],
		["output that is not JSON", { hook: { raw: `oops ${FIXTURE}` } }, "internal error"],
		["JSON with no updated output (the binary's own fail-open warning)", { hook: { stdout: { systemMessage: "qbit-vault hook failed" } } }, "internal error"],
		["an updated output of another shape", { hook: { stdout: { hookSpecificOutput: { updatedToolOutput: 7 } } } }, "internal error"],
	])("withholds on %s", async (_name, responses, reason) => {
		useFake(responses);
		const pi = mockPi();
		const { ctx, ui, views } = mockCtx();
		const result = await pi.emit("tool_result", resultEvent("read", [text(`k=${FIXTURE}`), image], { structuredContent: { output: FIXTURE } }), ctx);
		expect(result).toEqual({ content: [text(withheld(reason)), image] });
		expect(JSON.stringify(result)).not.toContain(FIXTURE);
		expect(everythingShown(ui, views)).not.toContain(FIXTURE);
	});

	it("withholds with the reason timeout when the binary does not answer in time", async () => {
		useFake(REDACT, { FAKE_QV_SLEEP_MS: "5000" });
		const guard = createGuard({ timeoutMs: 200 });
		const { ctx } = mockCtx();
		const result = await guard.onToolResult(resultEvent("bash", [text(`k=${FIXTURE}`)]) as any, ctx as any);
		expect(result).toEqual({ content: [text(withheld("timeout"))] });
	});

	it("never lets a failure inside the guard pass the output through", async () => {
		useFake(REDACT);
		const guard = createGuard();
		const { ctx } = mockCtx();
		const broken = { ...resultEvent("bash", [text(`k=${FIXTURE}`)]), get structuredContent(): never { throw new Error(FIXTURE); } };
		const result = await guard.onToolResult(broken as any, ctx as any);
		expect(result).toEqual({ content: [text(withheld("internal error"))] });
	});
});

describe("S6 the footer status handler keeps working next to the guard", () => {
	it("guards first, and a grant tool result still refreshes the status", async () => {
		const fake = useFake({ ...REDACT, grants: ok({ ok: true, grants: [] }) });
		const pi = mockPi();
		const { ctx, ui } = mockCtx();
		const guarded = await pi.emit("tool_result", resultEvent("bash", [text(`k=${FIXTURE}`)]), ctx);
		expect(guarded).toEqual({ content: [text("k=[REDACTED:API_KEY]")] });
		expect(fake.calls().map((c) => c.argv[0])).toEqual(["hook"]); // no status refresh for bash

		const grant = await pi.emit("tool_result", resultEvent("mcp__qbit_vault__secret_exec", [text("done")]), ctx);
		expect(grant).toBeUndefined();
		await vi.waitFor(() => expect(ui.setStatus).toHaveBeenCalled());
		expect(fake.calls().map((c) => c.argv[0])).toEqual(["hook", "grants"]);
	});
});

describe("S6 tool_call write guard", () => {
	it("blocks a write whose content carries a stored value, with the binary's exact reason", async () => {
		const fake = useFake(REDACT);
		const pi = mockPi();
		const { ctx, ui, views } = mockCtx();
		const result = await pi.emit("tool_call", callEvent("write", { path: "a.env", content: `K=${FIXTURE}` }), ctx);
		expect(result).toEqual({ block: true, reason: DENY });
		const [call] = fake.calls();
		expect(call!.argv).toEqual(["hook", "pre-write", "--host", "pi", "--unlock"]);
		expect(call!.argv.join(" ")).not.toContain(FIXTURE);
		expect(JSON.parse(call!.stdin)).toMatchObject({ hook_event_name: "PreToolUse", tool_name: "write", tool_input: { content: `K=${FIXTURE}` }, cwd: ctx.cwd });
		expect(JSON.stringify(result)).not.toContain(FIXTURE);
		expect(everythingShown(ui, views)).not.toContain(FIXTURE);
		expect(pi.pi.sendMessage).not.toHaveBeenCalled();
	});

	it("blocks an edit when any newText carries a value, and sends only the newTexts", async () => {
		const fake = useFake(REDACT);
		const pi = mockPi();
		const { ctx } = mockCtx();
		const input = {
			path: "a.txt",
			edits: [
				{ oldText: "OLD_ONE", newText: "fine" },
				{ oldText: "OLD_TWO", newText: `x ${FIXTURE}` },
			],
		};
		expect(await pi.emit("tool_call", callEvent("edit", input), ctx)).toEqual({ block: true, reason: DENY });
		const [call] = fake.calls();
		expect(JSON.parse(call!.stdin).tool_input).toEqual({ path: "a.txt", edits: [{ newText: "fine" }, { newText: `x ${FIXTURE}` }] });
		expect(call!.stdin).not.toContain("OLD_");
	});

	describe("every edit input form Pi accepts is checked", () => {
		const forms: Record<string, (t: string) => object> = {
			"edits as a JSON array string": (t) => ({ path: "a", edits: JSON.stringify([{ oldText: "o", newText: t }]) }),
			"edits as a JSON object string": (t) => ({ path: "a", edits: JSON.stringify({ oldText: "o", newText: t }) }),
			"edits as a single object": (t) => ({ path: "a", edits: { oldText: "o", newText: t } }),
			"top-level newText": (t) => ({ path: "a", oldText: "o", newText: t }),
			"top-level newText next to edits": (t) => ({ path: "a", edits: [{ oldText: "x", newText: "fine" }], newText: t }),
			"an unparseable edits string": (t) => ({ path: "a", edits: `not json ${t}` }),
		};
		it.each(Object.keys(forms))("blocks %s", async (name) => {
			useFake(REDACT);
			const pi = mockPi();
			const { ctx } = mockCtx();
			const result = await pi.emit("tool_call", callEvent("edit", forms[name]!(`x ${FIXTURE}`)), ctx);
			expect(result).toEqual({ block: true, reason: DENY });
			expect(JSON.stringify(result)).not.toContain(FIXTURE);
		});

		it("allows the clean versions of those forms", async () => {
			const fake = useFake(none);
			const pi = mockPi();
			const { ctx } = mockCtx();
			for (const name of Object.keys(forms)) {
				expect(await pi.emit("tool_call", callEvent("edit", forms[name]!("fine")), ctx)).toBeUndefined();
			}
			expect(fake.calls().length).toBe(Object.keys(forms).length);
		});

		it.each([42, true, null])("fails closed on edits of the wrong shape (%s)", async (bad) => {
			useFake(none);
			const pi = mockPi();
			const { ctx } = mockCtx();
			const result = await pi.emit("tool_call", callEvent("edit", { path: "a", edits: bad }), ctx);
			expect(result).toMatchObject({ block: true });
			expect(result.reason).toContain("could not check this edit for secrets");
		});

		it.each([
			["an entry's newText", { path: "a", edits: [{ oldText: "a", newText: 42 }] }],
			["an entry's newText object", { path: "a", edits: [{ oldText: "a", newText: { x: 1 } }] }],
			["a top-level newText", { path: "a", oldText: "a", newText: 42 }],
			["an entry's null newText", { path: "a", edits: [{ oldText: "a", newText: null }] }],
			["a top-level null newText", { path: "a", oldText: "a", newText: null }],
		])("fails closed on %s that is not text", async (_name, input) => {
			useFake(none);
			const pi = mockPi();
			const { ctx } = mockCtx();
			const result = await pi.emit("tool_call", callEvent("edit", input), ctx);
			expect(result).toMatchObject({ block: true });
			expect(result.reason).toContain("could not check this edit for secrets");
		});
	});

	it("allows a clean write and edit", async () => {
		useFake(none);
		const pi = mockPi();
		const { ctx } = mockCtx();
		expect(await pi.emit("tool_call", callEvent("write", { path: "a", content: "hello" }), ctx)).toBeUndefined();
		expect(await pi.emit("tool_call", callEvent("edit", { path: "a", edits: [{ oldText: "a", newText: "b" }] }), ctx)).toBeUndefined();
	});

	it("allows when qbit-vault is not installed", async () => {
		useFake(REDACT);
		process.env.QBIT_VAULT_BIN = process.platform === "win32" ? "C:\\no\\such\\qbit-vault.exe" : "/no/such/qbit-vault";
		const pi = mockPi();
		const { ctx } = mockCtx();
		expect(await pi.emit("tool_call", callEvent("write", { path: "a", content: FIXTURE }), ctx)).toBeUndefined();
	});

	it("does not spawn for other tools, an empty write or a malformed input", async () => {
		useFake(REDACT);
		const pi = mockPi();
		const { ctx } = mockCtx();
		expect(await pi.emit("tool_call", callEvent("bash", { command: `echo ${FIXTURE}` }), ctx)).toBeUndefined();
		expect(await pi.emit("tool_call", callEvent("read", { path: "a" }), ctx)).toBeUndefined();
		expect(await pi.emit("tool_call", callEvent("write", { content: "" }), ctx)).toBeUndefined();
		expect(await pi.emit("tool_call", callEvent("edit", { edits: [] }), ctx)).toBeUndefined();
		expect(vi.mocked(spawn)).not.toHaveBeenCalled();
	});

	it("checks the file name too, so an empty write to a file named by a value is blocked", async () => {
		const fake = useFake(REDACT);
		const pi = mockPi();
		const { ctx } = mockCtx();
		const input = { path: `dir/${FIXTURE}.txt`, content: "" };
		expect(await pi.emit("tool_call", callEvent("write", input), ctx)).toEqual({ block: true, reason: DENY });
		const [call] = fake.calls();
		expect(JSON.parse(call!.stdin).tool_input).toEqual(input);
		expect(call!.argv.join(" ")).not.toContain(FIXTURE);
	});

	it.each([
		["a crash with no output", { hook: { code: 3, raw: "" } }],
		["output that is not JSON", { hook: { raw: "nope" } }],
		["JSON that is neither a deny nor empty", { hook: { stdout: { systemMessage: "qbit-vault hook failed" } } }],
	])("blocks on %s", async (_name, responses) => {
		useFake(responses);
		const pi = mockPi();
		const { ctx } = mockCtx();
		expect(await pi.emit("tool_call", callEvent("write", { path: "a", content: FIXTURE }), ctx)).toEqual({
			block: true,
			reason: unchecked("internal error"),
		});
	});

	it("blocks with the reason timeout when the binary does not answer in time", async () => {
		useFake(REDACT, { FAKE_QV_SLEEP_MS: "5000" });
		const guard = createGuard({ timeoutMs: 200 });
		const { ctx } = mockCtx();
		const result = await guard.onToolCall(callEvent("write", { path: "a", content: FIXTURE }) as any, ctx as any);
		expect(result).toEqual({ block: true, reason: unchecked("timeout") });
	});
});

// The binary cannot be started, exits non-zero or answers more than the cap: the guard fails closed with
// the fixed reason, never with the answer, and never with what the failing process printed.
describe("S10.6 the guard's failure branches", () => {
	const OVER_CAP = String(16 * 1024 * 1024 + 1);
	const redactAnswer = {
		hookSpecificOutput: { hookEventName: "PostToolUse", updatedToolOutput: { stdout: "k=[REDACTED:API_KEY]" } },
	};
	const denyAnswer = {
		hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: DENY },
	};

	it("withholds the output when the binary cannot be started (a relative QBIT_VAULT_BIN)", async () => {
		useFake(REDACT);
		process.env.QBIT_VAULT_BIN = "./qbit-vault";
		const pi = mockPi();
		const { ctx } = mockCtx();
		const result = await pi.emit("tool_result", resultEvent("bash", [text(`k=${FIXTURE}`)]), ctx);
		expect(result).toEqual({ content: [text(withheld("internal error"))] });
		expect(vi.mocked(spawn)).not.toHaveBeenCalled();
	});

	it("blocks the edit when the binary cannot be started", async () => {
		useFake(REDACT);
		process.env.QBIT_VAULT_BIN = "./qbit-vault";
		const pi = mockPi();
		const { ctx } = mockCtx();
		const result = await pi.emit("tool_call", callEvent("write", { path: "a", content: FIXTURE }), ctx);
		expect(result).toEqual({ block: true, reason: unchecked("internal error") });
		expect(vi.mocked(spawn)).not.toHaveBeenCalled();
	});

	it("withholds the output on a non-zero exit even when stdout holds a valid answer", async () => {
		useFake({ hook: { code: 1, stdout: redactAnswer } });
		const pi = mockPi();
		const { ctx } = mockCtx();
		const result = await pi.emit("tool_result", resultEvent("bash", [text(`k=${FIXTURE}`)]), ctx);
		expect(result).toEqual({ content: [text(withheld("internal error"))] });
	});

	it("blocks the edit on a non-zero exit even when stdout holds a deny", async () => {
		useFake({ hook: { code: 1, stdout: denyAnswer } });
		const pi = mockPi();
		const { ctx } = mockCtx();
		const result = await pi.emit("tool_call", callEvent("write", { path: "a", content: FIXTURE }), ctx);
		expect(result).toEqual({ block: true, reason: unchecked("internal error") });
	});

	it("withholds the output when the answer is longer than the cap", async () => {
		useFake(REDACT, { FAKE_QV_FLOOD_BYTES: OVER_CAP });
		const pi = mockPi();
		const { ctx } = mockCtx();
		const result = await pi.emit("tool_result", resultEvent("bash", [text(`k=${FIXTURE}`)]), ctx);
		expect(result).toEqual({ content: [text(withheld("internal error"))] });
	});

	it("blocks the edit when the answer is longer than the cap", async () => {
		useFake(REDACT, { FAKE_QV_FLOOD_BYTES: OVER_CAP });
		const pi = mockPi();
		const { ctx } = mockCtx();
		const result = await pi.emit("tool_call", callEvent("write", { path: "a", content: FIXTURE }), ctx);
		expect(result).toEqual({ block: true, reason: unchecked("internal error") });
	});
});

// A binary older than v1.16.0 (v1.15.2 observed: exit 2, nothing on stdout, this on stderr) does not know
// `--unlock`. The guard retries once without it, and remembers for the session.
const oldStderr = (sub: string) => `error: unknown flag; see 'qbit-vault hook ${sub} --help'\nRun 'qbit-vault --help' for usage.\n`;
const oldBinary = (sub: string) => ({ hook: { mode: "redact" as const, unlockFails: { code: 2, stderr: oldStderr(sub) } } });
const argvs = (fake: ReturnType<typeof useFake>) => fake.calls().map((c) => c.argv);

describe("a qbit-vault binary older than v1.16.0 rejects --unlock", () => {
	it.each([
		["bash", "post-bash"],
		["read", "post-read"],
	])("%s: retries once without --unlock, answers as the retry does, then goes straight without the flag", async (tool, sub) => {
		const fake = useFake(oldBinary(sub));
		const pi = mockPi();
		const { ctx, ui, views } = mockCtx();
		const first = await pi.emit("tool_result", resultEvent(tool, [text(`k=${FIXTURE}\n`)]), ctx);
		expect(first).toEqual({ content: [text("k=[REDACTED:API_KEY]\n")] });
		expect(argvs(fake)).toEqual([
			["hook", sub, "--host", "pi", "--unlock"],
			["hook", sub, "--host", "pi"],
		]);
		// the retry carries the same event
		expect(fake.calls()[1]!.stdin).toBe(fake.calls()[0]!.stdin);

		const second = await pi.emit("tool_result", resultEvent(tool, [text(`k=${FIXTURE}\n`)]), ctx);
		expect(second).toEqual(first);
		expect(argvs(fake).slice(2)).toEqual([["hook", sub, "--host", "pi"]]);

		expect(JSON.stringify([first, second])).not.toContain(FIXTURE);
		expect(everythingShown(ui, views)).not.toContain(FIXTURE);
		expect(JSON.stringify(vi.mocked(spawn).mock.calls)).not.toContain(FIXTURE);
	});

	it("a clean output passes through after the retry", async () => {
		const fake = useFake(oldBinary("post-bash"));
		const pi = mockPi();
		const { ctx } = mockCtx();
		expect(await pi.emit("tool_result", resultEvent("bash", [text("hello")]), ctx)).toBeUndefined();
		expect(argvs(fake)).toHaveLength(2);
	});

	it("pre-write: retries once without --unlock, blocks as the retry does, then goes straight without the flag", async () => {
		const fake = useFake(oldBinary("pre-write"));
		const pi = mockPi();
		const { ctx } = mockCtx();
		const input = { path: "a.txt", content: `k=${FIXTURE}` };
		expect(await pi.emit("tool_call", callEvent("write", input), ctx)).toEqual({ block: true, reason: DENY });
		expect(argvs(fake)).toEqual([
			["hook", "pre-write", "--host", "pi", "--unlock"],
			["hook", "pre-write", "--host", "pi"],
		]);
		expect(await pi.emit("tool_call", callEvent("write", input), ctx)).toEqual({ block: true, reason: DENY });
		expect(argvs(fake).slice(2)).toEqual([["hook", "pre-write", "--host", "pi"]]);
		expect(await pi.emit("tool_call", callEvent("write", { path: "a.txt", content: "fine" }), ctx)).toBeUndefined();
		expect(argvs(fake)).toHaveLength(4);
	});

	it("the flag is remembered across the hook subcommands", async () => {
		const fake = useFake(oldBinary("post-bash"));
		const pi = mockPi();
		const { ctx } = mockCtx();
		await pi.emit("tool_result", resultEvent("bash", [text(`k=${FIXTURE}`)]), ctx);
		await pi.emit("tool_call", callEvent("write", { path: "a.txt", content: `k=${FIXTURE}` }), ctx);
		expect(argvs(fake).slice(2)).toEqual([["hook", "pre-write", "--host", "pi"]]);
	});

	it("a retry that fails is withheld with internal error", async () => {
		const fake = useFake({ hook: { code: 2, raw: "", unlockFails: { code: 2, stderr: oldStderr("post-bash") } } });
		const pi = mockPi();
		const { ctx } = mockCtx();
		// the call without --unlock gets {code:2, raw:""}: a failure of its own
		expect(await pi.emit("tool_result", resultEvent("bash", [text(`k=${FIXTURE}`)]), ctx)).toEqual({
			content: [text(withheld("internal error"))],
		});
		expect(argvs(fake)).toHaveLength(2);
	});
});

describe("a failure that is not the old binary's rejection is never retried", () => {
	const others: [string, { code: number; stderr: string }][] = [
		["another exit code with the same text", { code: 1, stderr: oldStderr("post-bash") }],
		["exit 2 with another text", { code: 2, stderr: "error: something else broke\n" }],
		["exit 2 with an unknown flag text for another flag", { code: 2, stderr: "error: unknown flag; see 'qbit-vault hook other --help'\n" }],
		["exit 2 with no text", { code: 2, stderr: "" }],
		["a crash", { code: 3, stderr: "panic: boom\n" }],
		["a signal-like exit", { code: 137, stderr: "" }],
	];
	it.each(others)("bash: %s stays internal error, one spawn", async (_name, unlockFails) => {
		const fake = useFake({ hook: { mode: "redact", unlockFails } });
		const pi = mockPi();
		const { ctx } = mockCtx();
		const result = await pi.emit("tool_result", resultEvent("bash", [text(`k=${FIXTURE}`)]), ctx);
		expect(result).toEqual({ content: [text(withheld("internal error"))] });
		expect(JSON.stringify(result)).not.toContain(FIXTURE);
		expect(argvs(fake)).toEqual([["hook", "post-bash", "--host", "pi", "--unlock"]]);
		// nothing was remembered: the next call still carries the flag
		await pi.emit("tool_result", resultEvent("bash", [text(`k=${FIXTURE}`)]), ctx);
		expect(argvs(fake)[1]).toEqual(["hook", "post-bash", "--host", "pi", "--unlock"]);
	});

	it.each(others)("pre-write: %s stays blocked with internal error, one spawn", async (_name, unlockFails) => {
		const fake = useFake({ hook: { mode: "redact", unlockFails } });
		const pi = mockPi();
		const { ctx } = mockCtx();
		expect(await pi.emit("tool_call", callEvent("write", { path: "a.txt", content: "x" }), ctx)).toEqual({
			block: true,
			reason: unchecked("internal error"),
		});
		expect(argvs(fake)).toEqual([["hook", "pre-write", "--host", "pi", "--unlock"]]);
	});

	it("rejection text on stdout, not stderr, is not a rejection", async () => {
		const fake = useFake({ hook: { code: 2, raw: oldStderr("post-bash") } });
		const pi = mockPi();
		const { ctx } = mockCtx();
		expect(await pi.emit("tool_result", resultEvent("bash", [text("x")]), ctx)).toEqual({
			content: [text(withheld("internal error"))],
		});
		expect(argvs(fake)).toHaveLength(1);
	});

	it("a timeout is not retried", async () => {
		const fake = useFake({ hook: { mode: "redact", unlockFails: { code: 2, stderr: oldStderr("post-bash") } } }, { FAKE_QV_SLEEP_MS: "2000" });
		const { ctx } = mockCtx();
		const guard = createGuard({ timeoutMs: 200 });
		const result = await guard.onToolResult(resultEvent("bash", [text(`k=${FIXTURE}`)]) as never, ctx as never);
		expect(result).toEqual({ content: [text(withheld("timeout"))] });
		expect(argvs(fake)).toEqual([["hook", "post-bash", "--host", "pi", "--unlock"]]);
	});

	it("a pre-write timeout is not retried", async () => {
		const fake = useFake({ hook: { mode: "redact", unlockFails: { code: 2, stderr: oldStderr("pre-write") } } }, { FAKE_QV_SLEEP_MS: "2000" });
		const { ctx } = mockCtx();
		const guard = createGuard({ timeoutMs: 200 });
		const result = await guard.onToolCall(callEvent("write", { path: "a.txt", content: "x" }) as never, ctx as never);
		expect(result).toEqual({ block: true, reason: unchecked("timeout") });
		expect(argvs(fake)).toHaveLength(1);
	});
});

describe("a binary that knows --unlock", () => {
	it("is spawned once, with --unlock, every time", async () => {
		const fake = useFake(REDACT);
		const pi = mockPi();
		const { ctx } = mockCtx();
		await pi.emit("tool_result", resultEvent("bash", [text(`k=${FIXTURE}`)]), ctx);
		await pi.emit("tool_result", resultEvent("bash", [text(`k=${FIXTURE}`)]), ctx);
		expect(argvs(fake)).toEqual([
			["hook", "post-bash", "--host", "pi", "--unlock"],
			["hook", "post-bash", "--host", "pi", "--unlock"],
		]);
	});
});
