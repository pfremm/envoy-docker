package model

import (
	"regexp"
	"sort"
	"strings"
)

// Rejection kinds: what a Rejection record dropped.
const (
	KindRouter     = "router"
	KindMiddleware = "middleware"
	KindService    = "service"
	KindTCPRouter  = "tcp_router"
	KindTCPService = "tcp_service"
	// KindTCPMiddleware is an envoy.tcp.middlewares definition.
	KindTCPMiddleware = "tcp_middleware"
	// KindContainer is a whole container skipped because its labels could
	// not even be attributed to individual routers.
	KindContainer = "container"
	// KindFile is a whole config file that failed to reload; the last
	// good version of it stays in use.
	KindFile = "file"
	// KindPlugin is a plugin catalog entry (PLUGINS_CONFIG_PATH) that
	// failed validation.
	KindPlugin = "plugin"
)

// Rejection records one router, middleware or service that discovery, the
// static config or the snapshot build dropped, for the info page. It never
// influences the snapshot.
type Rejection struct {
	// Source is where the definition came from: "docker" or "static".
	Source string
	// Origin locates the definition: "container (id)" or "container/router"
	// for docker, "path[index]" for the static config.
	Origin string
	// Kind is one of the Kind* constants.
	Kind string
	Name string
	// Reason is the routers_rejected reason class (the metrics.Reason
	// values).
	Reason string
	// Message is the human-readable reason, the error that was logged.
	// It may quote label values: run it through RedactSecrets before
	// showing it anywhere.
	Message string
}

// SortRejections sorts rejections in place by source, origin, kind, name,
// reason and message, so a list built from map iteration is deterministic.
func SortRejections(rs []Rejection) {
	sort.SliceStable(rs, func(i, j int) bool {
		a, b := rs[i], rs[j]
		switch {
		case a.Source != b.Source:
			return a.Source < b.Source
		case a.Origin != b.Origin:
			return a.Origin < b.Origin
		case a.Kind != b.Kind:
			return a.Kind < b.Kind
		case a.Name != b.Name:
			return a.Name < b.Name
		case a.Reason != b.Reason:
			return a.Reason < b.Reason
		}
		return a.Message < b.Message
	})
}

// Redacted is the placeholder that replaces secret material.
const Redacted = "[REDACTED]"

var (
	// secretTerm matches a word that names secret-bearing configuration:
	// basicauth users/usersfile, passwords, tokens, keys, credentials,
	// cookie secrets, client secrets, auth headers.
	secretTerm = regexp.MustCompile(`(?i)secret|passw|token|key|users|credential|authorization|cookie`)
	// quoted is a Go %q-style double-quoted string.
	quoted = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)
	// secretAssign is an unquoted key=value or key: value pair whose key
	// is secret-bearing.
	secretAssign = regexp.MustCompile(`(?i)([A-Za-z0-9_.\-]*(?:secret|passw|token|key|users|credential|authorization|cookie)[A-Za-z0-9_.\-]*)(\s*[=:]\s*)([^\s",;)\]}]+)`)
	// bearerCred is an HTTP Authorization credential (Bearer/Basic).
	bearerCred = regexp.MustCompile(`(?i)\b(bearer|basic)(\s+)[A-Za-z0-9._~+/=\-]{8,}`)
	// urlUserinfo is the user:password@ part of a URL.
	urlUserinfo = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.\-]*://)[^/@\s"]+@`)
)

// RedactSecrets returns msg with secret material replaced by [REDACTED]:
//   - once a secret-bearing term (secret, password, token, key, users,
//     credential, authorization, cookie; case-insensitive) has appeared,
//     every later double-quoted value is replaced, so a label value quoted
//     after its secret-bearing key never shows (a quoted string that itself
//     contains the term, such as a label key, is kept);
//   - unquoted key=value / key: value pairs with a secret-bearing key;
//   - Bearer/Basic HTTP credentials;
//   - the user:password@ userinfo of URLs.
//
// It errs on the side of over-redacting: messages are diagnostics.
func RedactSecrets(msg string) string {
	if msg == "" {
		return msg
	}
	msg = urlUserinfo.ReplaceAllString(msg, "${1}"+Redacted+"@")
	msg = bearerCred.ReplaceAllString(msg, "${1}${2}"+Redacted)
	var b strings.Builder
	armed := false
	last := 0
	for _, loc := range quoted.FindAllStringIndex(msg, -1) {
		before := msg[last:loc[0]]
		b.WriteString(redactAssignments(before))
		if secretTerm.MatchString(before) {
			armed = true
		}
		q := msg[loc[0]:loc[1]]
		switch {
		case armed:
			b.WriteString(`"` + Redacted + `"`)
		default:
			b.WriteString(q)
			if secretTerm.MatchString(q) {
				armed = true
			}
		}
		last = loc[1]
	}
	b.WriteString(redactAssignments(msg[last:]))
	return b.String()
}

func redactAssignments(s string) string {
	return secretAssign.ReplaceAllString(s, "${1}${2}"+Redacted)
}
