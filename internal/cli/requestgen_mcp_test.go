package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
)

// mcpTool runs one tools/call through a real `qbit-vault mcp` process loop and
// returns the tool result's text and the stderr of the server.
func (w *world) mcpTool(tool string, args map[string]any) (text string, isErr bool, stderr string) {
	w.t.Helper()
	b, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": args}})
	if err != nil {
		w.t.Fatal(err)
	}
	code, out, errs := w.serveMCP(`"id":3`, rpcInit, rpcInited, string(b))
	if code != exitcode.OK {
		w.t.Fatalf("%s: code=%d err=%q", tool, code, errs)
	}
	res := responses(w.t, out)[3]["result"].(map[string]any)
	text = res["content"].([]any)[0].(map[string]any)["text"].(string)
	isErr, _ = res["isError"].(bool)
	return text, isErr, errs
}

// Over the real MCP server: the agent asks for a key, installs the public half,
// uses the key with the agent, lists, checks and proposes to remove it; at no
// point does any tool result, the server's stderr or the audit log hold the
// private key (odd/tasks/ssh-keys.md S10, S12).
func TestMCPGenerateThenUseNeverReturnsThePrivateKey(t *testing.T) {
	w := newGenWorld(t)
	skipNoAgentOS(t)
	var texts []string
	seen := func(what, text, stderr string) {
		t.Helper()
		texts = append(texts, what+"\n"+text+"\n"+stderr)
	}

	// 1. secret_request generate: the user picks the session grant.
	withBackend(t, answers(pick(1)))
	text, isErr, errs := w.mcpTool("secret_request", map[string]any{"name": genKey, "generate": "ssh-ed25519", "reason": genReason, "locale": "en"})
	seen("secret_request", text, errs)
	var m map[string]any
	if err := json.Unmarshal([]byte(text), &m); err != nil || isErr || m["ok"] != true {
		t.Fatalf("secret_request: %v isErr=%v text=%s", err, isErr, text)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(m["public_key"].(string)))
	if err != nil || m["fingerprint"] != ssh.FingerprintSHA256(pub) || m["grant"].(map[string]any)["scope"] != "session" {
		t.Fatalf("response %s", text)
	}

	// 2. The key is used, not read: through the agent.
	text, isErr, errs = w.mcpTool("secret_exec", map[string]any{"command": child(t, "agent", "", 0), "secrets": []any{map[string]any{"name": "DEPLOY", "from": genKey, "as": "ssh-agent"}}, "locale": "en"})
	seen("secret_exec", text, errs)
	if isErr || !strings.Contains(text, "SIGN-OK "+genKey) {
		t.Fatalf("secret_exec: isErr=%v text=%s", isErr, text)
	}

	// 3. List and check describe it, never show it.
	text, _, errs = w.mcpTool("secret_list", map[string]any{"locale": "en"})
	seen("secret_list", text, errs)
	if !strings.Contains(text, `"name":"`+genKey+`"`) || !strings.Contains(text, `"name":"`+genKey+`_PUB"`) {
		t.Fatalf("secret_list: %s", text)
	}
	text, _, errs = w.mcpTool("secret_check", map[string]any{"names": []any{genKey}, "locale": "en"})
	seen("secret_check", text, errs)
	if !strings.Contains(text, `"looks_like":"pem"`) {
		t.Fatalf("secret_check: %s", text)
	}

	// 4. A removal proposal the user declines changes nothing.
	withBackend(t, answers(no()))
	text, _, errs = w.mcpTool("secret_manage", map[string]any{"action": "remove", "name": genKey, "layer": "global", "reason": "the staging server is gone", "locale": "en"})
	seen("secret_manage", text, errs)
	if !strings.Contains(text, "user_declined") {
		t.Fatalf("secret_manage: %s", text)
	}

	// 5. A generation refused as an existing name returns no key either.
	withBackend(t, answers(pick(0)))
	text, _, errs = w.mcpTool("secret_request", map[string]any{"name": genKey, "generate": "ssh-ed25519", "reason": genReason, "locale": "en"})
	seen("secret_request again", text, errs)
	if strings.Contains(text, "public_key") {
		t.Fatalf("a stored name was answered like a generation: %s", text)
	}

	for _, s := range texts {
		noKey(t, w, genKey, "an MCP result", s)
	}
	noKey(t, w, genKey, "audit", w.auditText())
	if len(w.auditEvents("ssh-keygen")) != 1 {
		t.Fatalf("audit: %s", w.auditText())
	}
}
