import { statSync } from "node:fs";
import { dirname, join } from "node:path";
import { BAD_NAME, failureText, NAME_PATTERN } from "./messages.js";
import { findMatches, loadPatterns, PATTERN_LABELS } from "./patterns.js";
import { runJson } from "./qbitvault.js";
const SET_TIMEOUT_MS = 20_000;
const DROPPED = "message not sent: it contained a secret";
const WITHHELD = "a value that looks like a secret was withheld from the message";
const STORE_FAILED = "qbit-vault could not store the secret";
const DROP = "Don't store, drop the message";
const OTHER_NAME = "Store under another name…";
/** True when `dir` or one of its parents has a `.git`, the way the CLI finds the project layer. */
function insideRepository(dir) {
    for (let current = dir;; current = dirname(current)) {
        try {
            statSync(join(current, ".git"));
            return true;
        }
        catch {
            // not here
        }
        if (dirname(current) === current)
            return false;
    }
}
/** Asks what to do with one value. `undefined` means drop the message. The value is never in a prompt. */
async function choose(ctx, match, repo) {
    const label = PATTERN_LABELS[match.id] ?? "secret";
    const everywhere = `Store as ${match.suggest} (all projects)`;
    const here = `Store as ${match.suggest} (this project)`;
    const options = [everywhere, ...(repo ? [here] : []), OTHER_NAME, DROP];
    const picked = await ctx.ui.select(`This looks like a ${label}. Store it in QBit Vault?`, options);
    if (picked === everywhere)
        return { name: match.suggest, layer: "global" };
    if (picked === here && repo)
        return { name: match.suggest, layer: "project" };
    if (picked !== OTHER_NAME)
        return undefined;
    let title = "Name for the secret";
    for (;;) {
        const typed = await ctx.ui.input(title, "NAME");
        if (typed === undefined)
            return undefined;
        const name = typed.trim();
        if (NAME_PATTERN.test(name))
            return { name, layer: "global" };
        // The rejected text is not echoed: it may have been the value.
        title = BAD_NAME;
    }
}
function notice(ctx, text) {
    try {
        ctx.ui?.notify(text, "warning");
    }
    catch {
        // no UI to tell: the message goes on (or is dropped) all the same
    }
}
function dropNotice(ctx) {
    notice(ctx, DROPPED);
}
/**
 * The text a session that cannot ask sends instead: every matched value is replaced by a fixed
 * placeholder that names the kind and nothing of the value, so the model and the client see why.
 */
function withhold(text, found) {
    let out = text;
    // Spans do not overlap and come in text order; replacing from the end keeps the earlier offsets valid.
    for (const match of [...found].reverse()) {
        const label = PATTERN_LABELS[match.id] ?? "secret";
        const placeholder = `[withheld by QBit Vault: looks like a ${label}; store it with qbit-vault set and use secret://NAME]`;
        out = out.slice(0, match.start) + placeholder + out.slice(match.end);
    }
    // The same value anywhere else the scan did not claim.
    for (const match of found) {
        if (match.value)
            out = out.split(match.value).join("[withheld by QBit Vault]");
    }
    return out;
}
/**
 * `pi.on("input")` handler (S6). A typed or pasted value that looks like a secret is never sent as
 * typed: the user stores it (and the text carries `secret://NAME` instead) or the message is dropped.
 * A session that cannot ask sends the message with each value replaced by a placeholder.
 */
export function createPasteHandler(onPatternsUnavailable = () => { }) {
    return async (event, ctx) => {
        // "interactive" is text typed or pasted in Pi's own terminal; "rpc" is text a user typed in another
        // frontend (IDE, desktop), so both are guarded. Only "extension" is skipped: that text is injected by
        // other extensions, not typed by the user, and rewriting or dropping it would break them.
        if (event.source !== "interactive" && event.source !== "rpc")
            return { action: "continue" };
        let patterns;
        try {
            patterns = loadPatterns();
        }
        catch {
            // A broken install must not block every message: they keep flowing, and the footer and a
            // one-time warning say that the guard is off.
            onPatternsUnavailable(ctx);
            return { action: "continue" };
        }
        const found = findMatches(event.text, patterns);
        if (found.length === 0)
            return { action: "continue" };
        // The values exist only in this array and in `text` until the call returns.
        const values = [];
        let text = event.text;
        try {
            if (!ctx.hasUI || ctx.mode !== "tui") {
                // Nobody to ask (subagents run `--mode rpc`): never send the value, never drop the message
                // silently. It goes on with the values withheld and the client can see why.
                text = withhold(text, found);
                notice(ctx, WITHHELD);
                return event.images ? { action: "transform", text, images: event.images } : { action: "transform", text };
            }
            const repo = insideRepository(ctx.cwd);
            for (const match of found) {
                if (values.includes(match.value))
                    continue; // already stored: replaced everywhere below
                values.push(match.value);
                const choice = await choose(ctx, match, repo);
                if (!choice) {
                    dropNotice(ctx);
                    return { action: "handled" };
                }
                const stored = await runJson(["set", choice.name, `--${choice.layer}`, "--stdin"], {
                    stdin: match.value,
                    timeoutMs: SET_TIMEOUT_MS,
                    cwd: ctx.cwd,
                });
                if (!stored.ok) {
                    let message = failureText(stored);
                    if (message.includes(match.value))
                        message = STORE_FAILED;
                    ctx.ui.notify(message, "error");
                    return { action: "handled" };
                }
                text = text.split(match.value).join(`secret://${choice.name}`);
                ctx.ui.notify(`stored as ${choice.name}`, "info");
            }
            return event.images ? { action: "transform", text, images: event.images } : { action: "transform", text };
        }
        finally {
            // JS strings cannot be wiped; drop every reference we hold.
            values.fill("");
            values.length = 0;
            found.length = 0;
            text = "";
        }
    };
}
