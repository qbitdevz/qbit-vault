package cli

import "strings"

// followsNamingConvention reports whether name is UPPER_SNAKE as docs/NAMING.md
// asks: only A-Z, 0-9 and `_`, a letter first, at least two `_`-separated
// tokens and none of them empty. Pure: it sees the name only.
func followsNamingConvention(name string) bool {
	if name == "" || name[0] < 'A' || name[0] > 'Z' {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	tokens := strings.Split(name, "_")
	for _, t := range tokens {
		if t == "" {
			return false
		}
	}
	return len(tokens) >= 2
}

// warnNaming is the line `set` prints on stderr for a name that does not
// follow the convention. It never blocks the command.
const warnNaming = "warning: This name does not follow the naming convention (SERVICE_INSTANCE_DATA, see docs/NAMING.md).\n"
