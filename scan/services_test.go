package scan

import "testing"

func TestServiceName(t *testing.T) {
	cases := map[int]string{
		22:    "ssh",
		80:    "http",
		443:   "https",
		3306:  "mysql",
		6379:  "redis",
		65000: "unknown",
	}
	for port, want := range cases {
		if got := ServiceName(port); got != want {
			t.Errorf("ServiceName(%d) = %q, want %q", port, got, want)
		}
	}
}

func TestSanitizeBanner(t *testing.T) {
	cases := map[string]string{
		"SSH-2.0-OpenSSH_9.6\r\n":    "SSH-2.0-OpenSSH_9.6",
		"  hello\tworld  ":           "helloworld",
		"HTTP/1.1 200 OK\r\nDate: x": "HTTP/1.1 200 OK",
		"\x00\x01binary\x7f":         "binary",
	}
	for in, want := range cases {
		if got := sanitizeBanner(in); got != want {
			t.Errorf("sanitizeBanner(%q) = %q, want %q", in, got, want)
		}
	}
}
