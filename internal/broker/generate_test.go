package broker

import (
	"context"
	"strings"
	"testing"
)

// secret_request with generate (odd/tasks/ssh-keys.md S10): a request for the
// vault to make a new SSH key, answered with the public key only.

type genFake struct {
	fake
	req RequestRequest
	res RequestResponse
}

func (f *genFake) Request(_ context.Context, e Envelope, r RequestRequest) (RequestResponse, error) {
	f.calls, f.env, f.req = append(f.calls, "request"), e, r
	return f.res, nil
}

func (f *genFake) Info() Info {
	i := f.fake.Info()
	i.SSHGenerate = true
	return i
}

const genReason = `"reason":"deploy the shop api to the staging server"`

func TestRequestGenerateReachesTheBackend(t *testing.T) {
	if GenerateSSHEd25519 != "ssh-ed25519" || SSHGenerate != 1 {
		t.Fatalf("constants: %q %d", GenerateSSHEd25519, SSHGenerate)
	}
	f := &genFake{res: RequestResponse{OK: true, Refs: []Ref{{Name: "SSH_DEPLOY", Ref: "secret://SSH_DEPLOY", Layer: "global"}},
		Ref: "secret://SSH_DEPLOY", Layer: "global", Grant: GrantInfo{Scope: "once"},
		PublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGdpbmVyYWxseSBmYWtlIGtleSBmb3IgYSB0ZXN0 SSH_DEPLOY@qbit-vault", Fingerprint: "SHA256:abc"}}
	out := string(Handle(context.Background(), []byte(env("request", `"name":"SSH_DEPLOY","generate":"ssh-ed25519",`+genReason+`,"suggested_scope":"once","suggested_layer":"project"`)), f, TransportModel))
	if f.req.Generate != "ssh-ed25519" || !f.req.Single || len(f.req.Fields) != 1 || f.req.Fields[0].Name != "SSH_DEPLOY" || f.req.SuggestedLayer != "project" {
		t.Fatalf("request=%+v out=%s", f.req, out)
	}
	for _, want := range []string{`"public_key":"ssh-ed25519 AAAA`, `"fingerprint":"SHA256:abc"`, `"ref":"secret://SSH_DEPLOY"`} {
		if !strings.Contains(out, want) {
			t.Errorf("response lacks %s: %s", want, out)
		}
	}
	// Without generate nothing changes: the fields are omitted.
	f = &genFake{res: RequestResponse{OK: true, Refs: []Ref{{Name: "A", Ref: "secret://A", Layer: "global"}}, Grant: GrantInfo{Scope: "once"}}}
	out = string(Handle(context.Background(), []byte(env("request", `"name":"A",`+genReason)), f, TransportModel))
	if f.req.Generate != "" || strings.Contains(out, "public_key") || strings.Contains(out, "fingerprint") {
		t.Fatalf("a plain request: %+v %s", f.req, out)
	}
}

func TestRequestGenerateIsValidated(t *testing.T) {
	long := strings.Repeat("A", 61) // 61 + _PUB is 65, over the name limit
	fit := strings.Repeat("A", 60)  // 60 + _PUB is 64
	cases := []struct{ name, extra, typ, msg string }{
		{"other algorithm", `"name":"K","generate":"rsa",` + genReason, "internal", "invalid request: generate"},
		{"case", `"name":"K","generate":"SSH-ED25519",` + genReason, "internal", "invalid request: generate"},
		{"empty", `"name":"K","generate":"",` + genReason, "internal", "invalid request: generate"},
		{"number", `"name":"K","generate":5,` + genReason, "internal", "invalid request: generate"},
		{"null", `"name":"K","generate":null,` + genReason, "internal", "invalid request: generate"},
		{"with fields", `"fields":[{"name":"K"}],"generate":"ssh-ed25519",` + genReason, "internal", "invalid request: generate"},
		{"public name too long", `"name":"` + long + `","generate":"ssh-ed25519",` + genReason, "invalid_name", "invalid secret name"},
		{"bad name", `"name":"k","generate":"ssh-ed25519",` + genReason, "invalid_name", "invalid secret name"},
		{"vague reason", `"name":"K","generate":"ssh-ed25519","reason":"needed!!"`, "reason_too_vague", "the reason is too vague"},
	}
	for _, c := range cases {
		f := &genFake{}
		typ, msg := refusalOf(t, call(t, f, TransportModel, env("request", c.extra)))
		if typ != c.typ || msg != c.msg {
			t.Errorf("%s: %s %q", c.name, typ, msg)
		}
		if len(f.calls) != 0 {
			t.Errorf("%s reached the backend", c.name)
		}
	}
	f := &genFake{res: RequestResponse{OK: true}}
	if m := call(t, f, TransportModel, env("request", `"name":"`+fit+`","generate":"ssh-ed25519",`+genReason)); m["ok"] != true {
		t.Errorf("a 60 character name was refused: %v", m)
	}
	// The wire name of the refusal never echoes the bad value.
	out := string(Handle(context.Background(), []byte(env("request", `"name":"K","generate":"TESTSECRET_algo",`+genReason)), &genFake{}, TransportModel))
	if strings.Contains(out, "TESTSECRET_") {
		t.Fatalf("the refusal echoes the input: %s", out)
	}
}

// capabilities reports ssh_generate only for a backend that offers it, after
// ssh_agent and before exec_jobs.
func TestCapabilitiesSSHGenerate(t *testing.T) {
	base := `{"ok":true,"contract":"qbit-vault.secrets-broker/v1","capabilities":"1.1","ops":["request","list","exec","manage","check","grant","revoke","capabilities"],"layers":["global","project"],"prompt_backends":["zenity","tty"],"field_kinds":["secret","text"],"max_fields":8,"keychain":"secret-service","streaming":true,"sync":false,"refusal_hints":1,"dialog_locale":1,"secret_check":1,"value_revert":1,"last_use":1,"secret_files":1,"all_projects_scope":1,"next_step_not_error":1,"other_project_names":1,"request_pick":1`
	got := string(Handle(context.Background(), []byte(env("capabilities", "")), &genFake{}, TransportHost))
	if want := base + `,"ssh_generate":1}` + "\n"; got != want {
		t.Errorf("generate only:\n got %s\nwant %s", got, want)
	}
	b := &bothFake{}
	got = string(Handle(context.Background(), []byte(env("capabilities", "")), b, TransportHost))
	if want := base + `,"ssh_agent":1,"ssh_generate":1,"exec_jobs":1}` + "\n"; got != want {
		t.Errorf("all rows:\n got %s\nwant %s", got, want)
	}
}

type bothFake struct{ genFake }

func (f *bothFake) Info() Info {
	i := f.genFake.Info()
	i.SSHAgent, i.ExecJobs = true, true
	return i
}
