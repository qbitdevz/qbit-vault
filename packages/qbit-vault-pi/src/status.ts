import type { ExtensionContext } from "@earendil-works/pi-coding-agent";
import { LOCKED, NOT_INSTALLED, OUTDATED_BINARY } from "./messages.js";
import { run, runJson } from "./qbitvault.js";
import { sessionId } from "./session.js";
import { version } from "./version.js";

export const STATUS_KEY = "qbit-vault";
/** Footer for a qbit-vault older than 1.4.0, which does not know `grants --no-prompt`. */
export const OUTDATED_FOOTER = "🔐 update qbit-vault";
const STATUS_TIMEOUT_MS = 10_000;
/** The cached release check (`update --check --json --cached`) has its own budget: a stale cache asks the network. */
const UPDATE_CHECK_TIMEOUT_MS = 10_000;

export function statusText(grants: number | null): string {
	if (grants === null) return "🔒 locked";
	if (grants === 0) return "🔐 vault";
	return `🔐 ${grants} ${grants === 1 ? "grant" : "grants"}`;
}

/** The footer and the notice when a newer release exists (`latest` is a checked version string). */
export const updateAvailableText = (latest: string): string => `🔐 qbit-vault ${latest} available: /vault update`;

const GUARD_OFF = "⚠ paste guard off";
export const PATTERNS_UNAVAILABLE =
	"qbit-vault-pi could not load its secret patterns; pasted secrets are not caught. Reinstall the extension.";

export type StatusRefresher = {
	/** The paste guard has no patterns: shows it in the footer and says so once. Messages keep flowing. */
	guardOff(ctx: ExtensionContext): void;
	/** Re-reads the grants and updates the footer. `announce` also reports a missing binary, a locked vault or a binary that is too old, once. */
	refresh(ctx: ExtensionContext, options?: { announce?: boolean }): Promise<void>;
	/**
	 * Asks the binary, from its cache, whether a newer release exists (update-notice S6). A newer one adds
	 * `🔐 qbit-vault <latest> available: /vault update` to the footer and says so once. Any failure, timeout
	 * or unknown answer shows nothing, and the call never rejects.
	 */
	checkUpdate(ctx: ExtensionContext): Promise<void>;
	/** The binary was just updated: the new-release notice no longer applies. */
	updated(): void;
};

export function createStatusRefresher(options: { updateTimeoutMs?: number } = {}): StatusRefresher {
	const updateTimeoutMs = options.updateTimeoutMs ?? UPDATE_CHECK_TIMEOUT_MS;
	let latest = 0;
	const announced = new Set<"not_installed" | "locked" | "outdated">();
	let pasteGuardOff = false;
	let guardWarned = false;
	let base: string | undefined; // the vault part of the footer, as of the last refresh
	let refreshed = false; // a refresh finished: the footer knows whether the binary is too old for the extension
	let newer: string | undefined; // the latest release when it is newer than the binary
	let newerAnnounced = false;
	let checks = 0;

	// A binary too old for the extension keeps the footer: its fix (`qbit-vault update`) comes first. Without a vault
	// (no binary, not initialized, a failed read) the footer shows nothing, the notice included.
	const newerText = () =>
		newer !== undefined && refreshed && base !== undefined && base !== OUTDATED_FOOTER ? updateAvailableText(newer) : undefined;
	const compose = () => [base, newerText(), pasteGuardOff ? GUARD_OFF : undefined].filter(Boolean).join(" · ") || undefined;
	/** Updates the footer and says once that a release exists. Throws on a stale context: callers catch. */
	const show = (ctx: ExtensionContext) => {
		ctx.ui.setStatus(STATUS_KEY, compose());
		const text = newerText();
		if (text && !newerAnnounced) {
			newerAnnounced = true;
			ctx.ui.notify(text, "info");
		}
	};

	return {
		guardOff(ctx) {
			pasteGuardOff = true;
			if (!ctx.hasUI) return;
			try {
				ctx.ui.setStatus(STATUS_KEY, compose());
				if (!guardWarned) {
					guardWarned = true;
					ctx.ui.notify(PATTERNS_UNAVAILABLE, "warning");
				}
			} catch {
				// A stale context: the guard stays off and the next refresh shows it.
			}
		},

		async refresh(ctx, options = {}) {
			if (!ctx.hasUI) return;
			const mine = ++latest;
			// --no-prompt: the footer reads the grants quietly; only a tool or a /vault command may open the unlock dialog.
			const outcome = await runJson(["grants", "--no-prompt"], { timeoutMs: STATUS_TIMEOUT_MS, cwd: ctx.cwd });

			let text: string | undefined;
			let problem: "not_installed" | "locked" | "outdated" | undefined;
			if (outcome.ok) {
				const list = Array.isArray(outcome.data.grants) ? outcome.data.grants : [];
				const own = sessionId(ctx);
				const count = list.filter((g) => {
					const session = (g as { session?: unknown } | null)?.session;
					return session === null || session === undefined || session === own;
				}).length;
				text = statusText(count);
				if (mine === latest) {
					announced.delete("locked");
					announced.delete("outdated");
				}
			} else if (outcome.reason === "not_installed") {
				problem = "not_installed";
			} else if (outcome.error?.code === "usage") {
				// A binary older than 1.4.0 rejects --no-prompt. Never retry without it: that call can open the unlock dialog.
				text = OUTDATED_FOOTER;
				problem = "outdated";
			} else if (outcome.error?.code === "vault_locked") {
				text = statusText(null);
				problem = "locked";
			}

			try {
				// A newer refresh owns the footer, but a one-time announcement is not its to drop.
				if (mine === latest) {
					base = text;
					refreshed = true;
					show(ctx);
				}
				if (options.announce && problem && !announced.has(problem)) {
					announced.add(problem);
					ctx.ui.notify(problem === "locked" ? LOCKED : problem === "outdated" ? OUTDATED_BINARY : NOT_INSTALLED, "warning");
				}
			} catch {
				// The context can be stale after a session switch; the footer is best effort.
			}
		},

		async checkUpdate(ctx) {
			if (!ctx.hasUI) return;
			const mine = ++checks;
			// Only a readable answer changes what is known: a newer release (`string`) or "nothing newer" (`null`).
			// A failed, timed-out or unreadable check leaves a release found earlier in place.
			let answer: string | null | undefined;
			try {
				const result = await run(["update", "--check", "--json", "--cached"], { timeoutMs: updateTimeoutMs, cwd: ctx.cwd });
				const body = result.kind === "done" && result.code === 0 ? result.json : undefined;
				if (typeof body === "object" && body !== null && !Array.isArray(body)) {
					const { update_available, latest } = body as Record<string, unknown>;
					if (update_available === true) answer = version(latest);
					else if (update_available === false) answer = null;
				}
			} catch {
				answer = undefined;
			}
			if (mine !== checks || answer === undefined || (answer ?? undefined) === newer) return;
			newer = answer ?? undefined;
			try {
				if (refreshed) show(ctx);
			} catch {
				// A stale context: the next refresh shows it.
			}
		},

		updated() {
			checks++;
			newer = undefined;
		},
	};
}
