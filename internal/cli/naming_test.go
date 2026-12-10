package cli

import "testing"

func TestFollowsNamingConvention(t *testing.T) {
	cases := []struct {
		name string
		want bool
	}{
		{"DOKPLOY_URL", true},
		{"GITHUB_TOKEN", true},
		{"AWS_ACCESS_KEY_ID", true},
		{"DOKPLOY_TEC5DEV_URL", true},
		{"SSH_TEC5DEV_USER", true},
		{"A_1", true},
		{"S3_BUCKET", true},
		{"", false},
		{"dokploy_url", false},
		{"Dokploy_URL", false},
		{"DOKPLOY_url", false},
		{"TOKEN", false},
		{"_TOKEN", false},
		{"TOKEN_", false},
		{"DOKPLOY__URL", false},
		{"1PASSWORD_TOKEN", false},
		{"_", false},
		{"A_B-C", false},
		{"A.B_C", false},
		{"A B_C", false},
		{"ÁB_CD", false},
	}
	for _, c := range cases {
		if got := followsNamingConvention(c.name); got != c.want {
			t.Errorf("followsNamingConvention(%q)=%v, want %v", c.name, got, c.want)
		}
	}
}
