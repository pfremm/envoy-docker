package model

import (
	"strings"
	"testing"
)

func TestRedactSecrets(t *testing.T) {
	tests := []struct {
		name, in string
		want     string
		leaks    []string
	}{
		{
			name: "quoted value after secret-bearing label key",
			in:   `label envoy.http.middlewares.a.basicauth.users has invalid value "admin:{SHA}qUqP5cyxm6YcTAhz05Hph5gvu9M="`,
			want: `label envoy.http.middlewares.a.basicauth.users has invalid value "[REDACTED]"`,
		},
		{
			name: "quoted label key containing the term is kept, its value is not",
			in:   `middleware label "envoy.http.middlewares.a.forwardauth.authtoken" has invalid value "s3cr3t"`,
			want: `middleware label "envoy.http.middlewares.a.forwardauth.authtoken" has invalid value "[REDACTED]"`,
		},
		{
			name: "names before the term survive",
			in:   `middleware "auth" basicauth.users cannot be empty`,
			want: `middleware "auth" basicauth.users cannot be empty`,
		},
		{
			name:  "key=value and key: value pairs",
			in:    `bad sso profile: client_secret=hunter2, cookieSecret: abcdef`,
			leaks: []string{"hunter2", "abcdef"},
		},
		{
			name:  "bearer credential",
			in:    `header Authorization Bearer eyJhbGciOiJIUzI1NiJ9.payload rejected`,
			leaks: []string{"eyJhbGciOiJIUzI1NiJ9"},
		},
		{
			name:  "url userinfo",
			in:    `forwardauth.address is not valid: http://alice:pa55word@auth:9000/verify`,
			want:  `forwardauth.address is not valid: http://[REDACTED]@auth:9000/verify`,
			leaks: []string{"pa55word", "alice"},
		},
		{
			name: "case-insensitive",
			in:   `label X.PASSWORD has invalid value "topsecret"`,
			want: `label X.PASSWORD has invalid value "[REDACTED]"`,
		},
		{
			name: "messages without secrets are unchanged",
			in:   `router "web" references unknown middleware "auth"`,
			want: `router "web" references unknown middleware "auth"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := RedactSecrets(tt.in)
			if tt.want != "" && got != tt.want {
				t.Errorf("RedactSecrets(%q)\n got %q\nwant %q", tt.in, got, tt.want)
			}
			for _, leak := range tt.leaks {
				if strings.Contains(got, leak) {
					t.Errorf("RedactSecrets(%q) = %q still contains %q", tt.in, got, leak)
				}
			}
			if len(tt.leaks) > 0 && !strings.Contains(got, Redacted) {
				t.Errorf("RedactSecrets(%q) = %q, want a %s marker", tt.in, got, Redacted)
			}
		})
	}
}

func TestSortRejections(t *testing.T) {
	rs := []Rejection{
		{Source: "static", Origin: "a.yaml[0]", Kind: KindRouter, Name: "x"},
		{Source: "docker", Origin: "web (2)", Kind: KindRouter, Name: "b"},
		{Source: "docker", Origin: "web (2)", Kind: KindMiddleware, Name: "z"},
		{Source: "docker", Origin: "api (1)", Kind: KindService, Name: "s"},
		{Source: "docker", Origin: "web (2)", Kind: KindRouter, Name: "a"},
	}
	SortRejections(rs)
	var got []string
	for _, r := range rs {
		got = append(got, r.Source+"|"+r.Origin+"|"+r.Kind+"|"+r.Name)
	}
	want := []string{
		"docker|api (1)|service|s",
		"docker|web (2)|middleware|z",
		"docker|web (2)|router|a",
		"docker|web (2)|router|b",
		"static|a.yaml[0]|router|x",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("order:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
