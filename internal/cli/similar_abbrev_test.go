package cli

import (
	"reflect"
	"testing"
)

// The abbreviation rule (odd/tasks/agent-guidance.md S3): a token of a stored
// name that abbreviates a word of its description is read as that word.
func TestSimilarStoredNamesReadsAbbreviationsThroughTheDescription(t *testing.T) {
	cf := func(desc string) []storedName { return []storedName{{Name: "CF_API_TOKEN", Description: desc}} }
	cases := []struct {
		name   string
		asked  string
		stored []storedName
		want   []string
	}{
		{"the service is spelled out in the description (usual rule on the expanded name)", "CLOUDFLARE_API_TOKEN", cf("Cloudflare API token"), []string{"CF_API_TOKEN"}},
		{"the expanded word is in the asked name and the last token is the same", "CLOUDFLARE_TOKEN", cf("Cloudflare API token"), []string{"CF_API_TOKEN"}},
		{"case does not matter", "cloudflare_token", cf("CLOUDFLARE api TOKEN"), []string{"CF_API_TOKEN"}},
		{"without a description the abbreviation is not known", "CLOUDFLARE_TOKEN", cf(""), nil},
		{"a description that does not name the service", "CLOUDFLARE_TOKEN", cf("DNS for the blog"), nil},
		{"the last token must be the same", "CLOUDFLARE_KEY", cf("Cloudflare API token"), nil},
		{"the abbreviation must start with the word's letter", "CLOUDFLARE_TOKEN", []storedName{{Name: "LF_API_TOKEN", Description: "Cloudflare API token"}}, nil},
		{"its letters must come in order", "CLOUDFLARE_TOKEN", []storedName{{Name: "CFL_API_TOKEN", Description: "Cloudflare API token"}, {Name: "CFO_API_TOKEN", Description: "Cloudflare API token"}}, []string{"CFL_API_TOKEN"}},
		{"one letter is not an abbreviation", "CLOUDFLARE_TOKEN", []storedName{{Name: "C_API_TOKEN", Description: "Cloudflare API token"}}, nil},
		{"the whole word is not an abbreviation of itself", "OTHER_TOKEN", []storedName{{Name: "CLOUDFLARE_API_TOKEN", Description: "Cloudflare API token"}}, nil},
		{"the usual rule still works without a description", "TEC5_DOKPLOY_URL", []storedName{{Name: "DOKPLOY_URL"}}, []string{"DOKPLOY_URL"}},
		{"never itself", "CF_API_TOKEN", cf("Cloudflare API token"), nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var got []string
			for _, s := range similarStoredNames(c.asked, c.stored) {
				got = append(got, s.Name)
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("similarStoredNames(%q) = %q, want %q", c.asked, got, c.want)
			}
		})
	}
}

func TestAbbreviates(t *testing.T) {
	for _, c := range []struct {
		tok, word string
		want      bool
	}{
		{"cf", "cloudflare", true}, {"cloud", "cloudflare", true}, {"cldflr", "cloudflare", true},
		{"cf", "cf", false}, {"c", "cloudflare", false}, {"fc", "cloudflare", false},
		{"cloudflare", "cf", false}, {"xf", "cloudflare", false}, {"cz", "cloudflare", false},
	} {
		if got := abbreviates(c.tok, c.word); got != c.want {
			t.Errorf("abbreviates(%q, %q) = %v, want %v", c.tok, c.word, got, c.want)
		}
	}
}
