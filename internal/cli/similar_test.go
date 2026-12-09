package cli

import (
	"reflect"
	"testing"
)

func TestSimilarNames(t *testing.T) {
	cases := []struct {
		name   string
		asked  string
		stored []string
		want   []string
	}{
		{"stored is a token suffix of the asked name", "TEC5_DEV_DOKPLOY_URL", []string{"DOKPLOY_URL", "DOKPLOY_API_KEY"}, []string{"DOKPLOY_URL"}},
		{"asked is a token suffix of a stored name", "DOKPLOY_URL", []string{"TEC5_DEV_DOKPLOY_URL"}, []string{"TEC5_DEV_DOKPLOY_URL"}},
		{"same last two tokens", "DEV_DOKPLOY_URL", []string{"PROD_DOKPLOY_URL", "PROD_DOKPLOY_KEY"}, []string{"PROD_DOKPLOY_URL"}},
		{"case-insensitive", "tec5_dokploy_url", []string{"DOKPLOY_URL"}, []string{"DOKPLOY_URL"}},
		{"never itself", "DOKPLOY_URL", []string{"DOKPLOY_URL"}, nil},
		{"never itself, whatever the case", "DOKPLOY_URL", []string{"dokploy_url"}, nil},
		{"suffix is by whole tokens", "XDOKPLOY_URL", []string{"DOKPLOY_URL", "OKPLOY_URL"}, nil},
		{"a shared first token is not enough", "DOKPLOY_URL", []string{"DOKPLOY_API_KEY", "DOKPLOY_TOKEN"}, nil},
		{"one shared last token is not enough", "A_B_URL", []string{"C_D_URL"}, nil},
		{"nothing similar", "GITHUB_TOKEN", []string{"DOKPLOY_URL", "AWS_REGION"}, nil},
		{"no stored names", "GITHUB_TOKEN", nil, nil},
		{"sorted", "A_B_C", []string{"Z_B_C", "M_B_C", "B_C", "C"}, []string{"B_C", "C", "M_B_C"}},
		{"at most three, the first three sorted", "A_B_C", []string{"E_B_C", "D_B_C", "C", "B_C", "F_B_C"}, []string{"B_C", "C", "D_B_C"}},
		{"duplicates collapse", "TEC5_DOKPLOY_URL", []string{"DOKPLOY_URL", "DOKPLOY_URL"}, []string{"DOKPLOY_URL"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := similarNames(c.asked, c.stored)
			if len(got) == 0 && len(c.want) == 0 {
				return
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("similarNames(%q, %q) = %q, want %q", c.asked, c.stored, got, c.want)
			}
		})
	}
}
