package verification

import "testing"

func TestDeriveInjectionPoint(t *testing.T) {
	cases := []struct {
		name        string
		url         string
		class       string
		wantParam   string
		wantPayload string
	}{
		{"preferred q", "http://t/s?q=hello&x=1", "xss", "q", ""},
		{"idor numeric", "http://t/profile?id=1", "idor", "id", "2"},
		{"idor nonnumeric", "http://t/profile?id=abc", "idor", "id", ""},
		{"sole param fallback", "http://t/p?foo=bar", "xss", "foo", ""},
		{"multi nonpreferred", "http://t/p?a=1&b=2", "xss", "", ""},
		{"no query", "http://t/path", "xss", "", ""},
		{"redirect param", "http://t/r?next=/home", "open redirect", "next", ""},
		{"auth numeric", "http://t/u?uid=41", "auth_bypass", "uid", "42"},
		{"nil baseline", "", "xss", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var b *Request
			if tc.url != "" {
				b = &Request{Method: "GET", URL: tc.url}
			}
			p, in, pay := DeriveInjectionPoint(b, tc.class)
			if p != tc.wantParam || pay != tc.wantPayload {
				t.Fatalf("got (%q,%q,%q) want param=%q payload=%q", p, in, pay, tc.wantParam, tc.wantPayload)
			}
			if p != "" && in != "query" {
				t.Fatalf("paramIn = %q, want query", in)
			}
		})
	}
}
