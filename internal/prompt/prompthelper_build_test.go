package prompt

import "testing"

// build fails closed on its own: asked to build the request of a dialog a
// helper cannot be asked, it gives a command that cannot run and carries no
// request, never one with an empty or a confirm kind (check is not what the
// safety of the helper's protocol rests on).
func TestHelperBuildFailsClosedOnAnUnexpectedKind(t *testing.T) {
	for _, kind := range []dialogKind{dialogShow, dialogForm, dialogKind(-1), dialogKind(7), dialogKind(1000)} {
		c := helperTool{}.build(firstHelper, dialog{kind: kind, title: dialogTitle, text: "Remove X?"})
		if c.Path != "" || len(c.Stdin) != 0 || len(c.Args) != 0 {
			t.Errorf("kind %d: build gave a command that can run: %+v", kind, c)
		}
	}
	// A dialog the helper knows is still built.
	c := helperTool{}.build(firstHelper, dialog{kind: dialogConfirm, title: dialogTitle, text: "Remove X?"})
	if c.Path != firstHelper || len(c.Stdin) == 0 {
		t.Errorf("confirm: %+v", c)
	}
}
