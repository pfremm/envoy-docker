package model

import (
	"strings"
	"testing"
)

func TestValidateTCPMiddlewareChain(t *testing.T) {
	plugin := func(mw, name, cfg string) Middleware {
		return Middleware{Name: mw, Plugin: &PluginMiddleware{Name: name, Config: cfg}}
	}
	for _, tc := range []struct {
		name  string
		chain []Middleware
		err   string
	}{
		{"empty", nil, ""},
		{"plugins", []Middleware{plugin("a", "stats", `{"tag":"db"}`), plugin("b", "audit", "")}, ""},
		{"twice", []Middleware{plugin("a", "stats", ""), plugin("b", "stats", `{}`)}, `middleware "a" and "b" both enable plugin "stats"; a router can enable a plugin only once`},
		{"not a plugin", []Middleware{{Name: "c", CORS: &CORSMiddleware{AllowOrigins: []string{"*"}}}}, `middleware "c" is not a plugin middleware; TCP routers only support plugin middlewares`},
		{"invalid", []Middleware{plugin("a", "", "")}, "plugin.name is required"},
		{"bad config", []Middleware{plugin("a", "stats", "[1]")}, "must be a JSON object"},
	} {
		err := ValidateTCPMiddlewareChain(tc.chain)
		if tc.err == "" && err != nil || tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.err)
		}
	}
}
