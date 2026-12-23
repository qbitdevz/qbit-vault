package broker

import (
	"encoding/json"
	"strings"
	"testing"
)

// `use` (capability row request_pick) is present only when the user answered a
// new name with a stored secret; an answer without it is the one it always was.
func TestRequestResponseUseIsAdditive(t *testing.T) {
	plain, _ := json.Marshal(RequestResponse{OK: true, Refs: []Ref{{Name: "A_KEY", Ref: "secret://A_KEY", Layer: "global"}}})
	if strings.Contains(string(plain), `"use"`) {
		t.Fatalf("a plain answer carries use: %s", plain)
	}
	picked, _ := json.Marshal(RequestResponse{OK: true,
		Refs: []Ref{{Name: "CLOUDFLARE_API_TOKEN", Ref: "secret://CF_API_TOKEN", Layer: "global", Use: "CF_API_TOKEN"}},
		Ref:  "secret://CF_API_TOKEN", Layer: "global", Use: "CF_API_TOKEN"})
	want := `{"ok":true,"refs":[{"name":"CLOUDFLARE_API_TOKEN","ref":"secret://CF_API_TOKEN","layer":"global","use":"CF_API_TOKEN"}],"ref":"secret://CF_API_TOKEN","layer":"global","use":"CF_API_TOKEN","grant":{"scope":"","expires_at":null}}`
	if string(picked) != want {
		t.Fatalf("got  %s\nwant %s", picked, want)
	}
}
