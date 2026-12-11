package compose

import (
	"fmt"
	"strings"
)

// Interpolate expands compose-style variables in s from lookup:
//
//	$$                literal $
//	$VAR, ${VAR}      the value ("" when unset)
//	${VAR:-default}   default when VAR is unset or empty
//	${VAR-default}    default when VAR is unset
//	${VAR:?message}   error when VAR is unset or empty
//	${VAR?message}    error when VAR is unset
//	${VAR:+other}     other when VAR is set and non-empty, else ""
//	${VAR+other}      other when VAR is set, else ""
//
// Defaults, messages and replacements are interpolated themselves, so they
// may nest (${A:-${B}}). Any other use of $ is an error.
func Interpolate(s string, lookup LookupFunc) (string, error) {
	if !strings.Contains(s, "$") {
		return s, nil
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		c := s[i]
		if c != '$' {
			b.WriteByte(c)
			i++
			continue
		}
		if i+1 >= len(s) {
			return "", fmt.Errorf("invalid interpolation in %q: a trailing $ must be written as $$", s)
		}
		switch next := s[i+1]; {
		case next == '$':
			b.WriteByte('$')
			i += 2
		case next == '{':
			end := matchingBrace(s, i+1)
			if end < 0 {
				return "", fmt.Errorf("invalid interpolation in %q: unterminated ${", s)
			}
			v, err := expandBraced(s[i+2:end], lookup)
			if err != nil {
				return "", err
			}
			b.WriteString(v)
			i = end + 1
		case isNameStart(next):
			j := i + 1
			for j < len(s) && isNameChar(s[j]) {
				j++
			}
			v, _ := lookup(s[i+1 : j])
			b.WriteString(v)
			i = j
		default:
			return "", fmt.Errorf("invalid interpolation in %q: $ must start $VAR, ${VAR} or $$", s)
		}
	}
	return b.String(), nil
}

// matchingBrace returns the index of the } closing the { at open, counting
// nested ${...}, or -1.
func matchingBrace(s string, open int) int {
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// expandBraced expands the inside of one ${...}.
func expandBraced(inner string, lookup LookupFunc) (string, error) {
	j := 0
	for j < len(inner) && (j == 0 && isNameStart(inner[j]) || j > 0 && isNameChar(inner[j])) {
		j++
	}
	name, rest := inner[:j], inner[j:]
	if name == "" {
		return "", fmt.Errorf("invalid interpolation ${%s}: missing variable name", inner)
	}
	value, set := lookup(name)
	if rest == "" {
		return value, nil
	}
	op, arg := rest[:1], rest[1:]
	if op == ":" && len(rest) >= 2 {
		op, arg = rest[:2], rest[2:]
	}
	switch op {
	case ":-", "-":
		if set && (op == "-" || value != "") {
			return value, nil
		}
		return Interpolate(arg, lookup)
	case ":?", "?":
		if set && (op == "?" || value != "") {
			return value, nil
		}
		msg, err := Interpolate(arg, lookup)
		if err != nil {
			return "", err
		}
		if msg == "" {
			msg = "variable is not set"
		}
		return "", fmt.Errorf("required variable %s is missing a value: %s", name, msg)
	case ":+", "+":
		if set && (op == "+" || value != "") {
			return Interpolate(arg, lookup)
		}
		return "", nil
	}
	return "", fmt.Errorf("invalid interpolation ${%s}: unsupported operator after %s", inner, name)
}

func isNameStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isNameChar(c byte) bool {
	return isNameStart(c) || c >= '0' && c <= '9'
}
