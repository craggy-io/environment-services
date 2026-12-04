package xfer

import "testing"

func TestCleanTarNameEdgeCases(t *testing.T) {
	cases := map[string]string{
		"a//b/./c.txt":  "a/b/c.txt",
		"dir/sub///":    "dir/sub",
		"././a/b/":      "a/b",
		"/leading/path": "leading/path",
		".hidden":       ".hidden",
		"C:evil.txt":    "",
		"/C:/evil.txt":  "",
		"a/../b":        "",
		"a\\b":          "",
		"a\x00b":        "",
		"///":           "",
		"./.":           "",
	}
	for in, want := range cases {
		if got := cleanTarName(in); got != want {
			t.Errorf("cleanTarName(%q) = %q, want %q", in, got, want)
		}
	}
}
