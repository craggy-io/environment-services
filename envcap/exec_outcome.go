package envcap

import "strings"

// androidExecTools are the Android shell tools whose process exit
// code does not reflect success: am, pm and cmd report failures on
// their output while still exiting 0.
var androidExecTools = map[string]bool{"am": true, "pm": true, "cmd": true}

// androidExecOutcome classifies an Android shell command for
// env.exec. ok is false when the command runs one of
// androidExecTools and its output carries a failure signature, with
// reason the first such line; for every other command ok mirrors
// exit == 0. stderr is checked first (am writes its errors there).
func androidExecOutcome(argv []string, exit int, stdout, stderr []byte) (reason string, ok bool) {
	if !androidExecTools[execTool(argv)] {
		return "", exit == 0
	}
	if line := firstFailureLine(stderr); line != "" {
		return line, false
	}
	if line := firstFailureLine(stdout); line != "" {
		return line, false
	}
	return "", exit == 0
}

// execTool is the base name of the tool a command runs, seeing
// through `sh -c "<line>"` and `su [user] [-c]` wrappers.
func execTool(argv []string) string {
	args := argv
	for len(args) > 0 {
		tool := baseToolName(args[0])
		switch tool {
		case "sh", "bash":
			if len(args) >= 3 && args[1] == "-c" {
				args = splitShellWords(args[2])
				continue
			}
			return tool
		case "su":
			rest := args[1:]
			// Optional user argument before command or -c (e.g. "su 0 am ..." or "su root -c ...").
			if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") && !androidExecTools[baseToolName(rest[0])] {
				rest = rest[1:]
			}
			if len(rest) >= 2 && rest[0] == "-c" {
				if len(rest) == 2 {
					args = splitShellWords(rest[1])
				} else {
					args = rest[1:]
				}
				continue
			}
			if len(rest) > 0 {
				args = rest
				continue
			}
			return tool
		default:
			return tool
		}
	}
	return ""
}

func baseToolName(s string) string {
	s = strings.Trim(s, `"'`)
	if i := strings.LastIndexByte(s, '/'); i >= 0 {
		s = s[i+1:]
	}
	return s
}

func splitShellWords(line string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	inWord := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
			inWord = true
		case ' ', '\t', '\n', '\r':
			if inWord {
				out = append(out, cur.String())
				cur.Reset()
				inWord = false
			}
		default:
			cur.WriteByte(c)
			inWord = true
		}
	}
	if inWord {
		out = append(out, cur.String())
	}
	return out
}

// firstFailureLine returns the first output line that signals an
// Android tool failure, or "".
func firstFailureLine(b []byte) string {
	for _, raw := range strings.Split(string(b), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if strings.Contains(line, "brought to the front") ||
			strings.Contains(line, "delivered to currently running") {
			continue
		}
		if line == "Error" || strings.HasPrefix(line, "Error:") || strings.HasPrefix(line, "Error ") ||
			line == "Failure" || strings.HasPrefix(line, "Failure [") || strings.HasPrefix(line, "Failure:") ||
			strings.HasPrefix(line, "Exception:") || strings.HasPrefix(line, "Exception ") ||
			strings.HasPrefix(line, "java.lang.") || strings.HasPrefix(line, "android.os.") ||
			strings.HasPrefix(line, "Unknown command") || strings.HasPrefix(line, "Can't find service:") ||
			strings.Contains(line, "Activity not started") {
			return line
		}
	}
	return ""
}
