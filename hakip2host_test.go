package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParsePorts(t *testing.T) {
	ports, err := parsePorts("443")
	if err != nil {
		t.Fatalf("parsePorts(443): %v", err)
	}
	if len(ports) != 1 || ports[0] != 443 {
		t.Fatalf("got %v, want [443]", ports)
	}

	ports, err = parsePorts("443, 8443,443")
	if err != nil {
		t.Fatalf("parsePorts: %v", err)
	}
	if len(ports) != 2 || ports[0] != 443 || ports[1] != 8443 {
		t.Fatalf("got %v, want [443 8443]", ports)
	}

	if _, err := parsePorts("0"); err == nil {
		t.Fatal("expected error for port 0")
	}
	if _, err := parsePorts("abc"); err == nil {
		t.Fatal("expected error for non-numeric port")
	}
}

func TestParseTargetAndTLSURL(t *testing.T) {
	cases := []struct {
		in       string
		wantHost string
		wantPort int
		wantURL  string
	}{
		{"1.2.3.4", "1.2.3.4", 0, "https://1.2.3.4"},
		{"1.2.3.4:8443", "1.2.3.4", 8443, "https://1.2.3.4:8443"},
		{"https://1.2.3.4", "1.2.3.4", 0, "https://1.2.3.4"},
		{"http://1.2.3.4:8443", "1.2.3.4", 8443, "https://1.2.3.4:8443"},
		{"https://1.2.3.4:8443/foo?x=1", "1.2.3.4", 8443, "https://1.2.3.4:8443/foo?x=1"},
		{"https://user:pass@1.2.3.4:8443/foo", "1.2.3.4", 8443, "https://user:pass@1.2.3.4:8443/foo"},
		{"::1", "::1", 0, "https://[::1]"},
		{"::1:8443", "::1", 8443, "https://[::1]:8443"},
		{"::1:18443", "::1", 18443, "https://[::1]:18443"},
		{"https://::1:18443", "::1", 18443, "https://[::1]:18443"},
		{"http://::1:18443", "::1", 18443, "https://[::1]:18443"},
		{"[::1]", "::1", 0, "https://[::1]"},
		{"[::1]:8443", "::1", 8443, "https://[::1]:8443"},
		{"https://[::1]", "::1", 0, "https://[::1]"},
		{"https://[::1]/foo?x=1", "::1", 0, "https://[::1]/foo?x=1"},
		{"2001:db8::1", "2001:db8::1", 0, "https://[2001:db8::1]"},
		{"https://2001:db8::1", "2001:db8::1", 0, "https://[2001:db8::1]"},
	}

	for _, tc := range cases {
		host, port, err := parseTarget(tc.in)
		if err != nil {
			t.Errorf("parseTarget(%q): %v", tc.in, err)
			continue
		}
		if host != tc.wantHost || port != tc.wantPort {
			t.Errorf("parseTarget(%q) = (%q, %d), want (%q, %d)", tc.in, host, port, tc.wantHost, tc.wantPort)
		}

		gotURL := tlsRequestURL(tc.in, 443, false)
		if port != 0 {
			gotURL = tlsRequestURL(tc.in, port, false)
		}
		if gotURL != tc.wantURL {
			t.Errorf("tlsRequestURL for %q = %q, want %q", tc.in, gotURL, tc.wantURL)
		}

		parsed, err := url.Parse(gotURL)
		if err != nil {
			t.Errorf("url.Parse(%q): %v", gotURL, err)
			continue
		}
		if parsed.Hostname() != tc.wantHost {
			t.Errorf("parsed hostname for %q = %q, want %q", gotURL, parsed.Hostname(), tc.wantHost)
		}
	}

	if got := tlsRequestURL("1.2.3.4", 8443, true); got != "https://1.2.3.4:8443" {
		t.Errorf("custom port URL = %q", got)
	}
	if got := tlsRequestURL("https://user:pass@1.2.3.4/foo?x=1", 8443, true); got != "https://user:pass@1.2.3.4:8443/foo?x=1" {
		t.Errorf("custom port URL with userinfo/path = %q", got)
	}
	if got := sslDisplayTarget("1.2.3.4", 8443, false); got != "1.2.3.4" {
		t.Errorf("default display = %q", got)
	}
	if got := sslDisplayTarget("1.2.3.4", 8443, true); got != "1.2.3.4:8443" {
		t.Errorf("-ports display = %q", got)
	}
	if got := sslDisplayTarget("::1", 8443, true); got != "[::1]:8443" {
		t.Errorf("-ports IPv6 display = %q", got)
	}

	// Unbracketed IPv6 without a port is what currently breaks TLS checks.
	broken, err := url.Parse("https://::1")
	if err != nil {
		t.Fatal(err)
	}
	if broken.Hostname() == "::1" && broken.Port() == "" {
		t.Fatal("expected unbracketed https://::1 to be misparsed")
	}
}

func TestResolverAddress(t *testing.T) {
	if got := resolverAddress("1.1.1.1", 53); got != "1.1.1.1:53" {
		t.Fatalf("IPv4 resolver address = %q", got)
	}
	if got := resolverAddress("2001:4860:4860::8888", 53); got != "[2001:4860:4860::8888]:53" {
		t.Fatalf("IPv6 resolver address = %q", got)
	}
	if got := resolverAddress("[2001:4860:4860::8888]", 53); got != "[2001:4860:4860::8888]:53" {
		t.Fatalf("bracketed IPv6 resolver address = %q", got)
	}

	if _, err := net.ResolveUDPAddr("udp", fmt.Sprintf("%s:%d", "2001:4860:4860::8888", 53)); err == nil {
		t.Fatal("expected unbracketed IPv6 resolver address to be invalid")
	}
	if _, err := net.ResolveUDPAddr("udp", resolverAddress("2001:4860:4860::8888", 53)); err != nil {
		t.Fatalf("bracketed IPv6 resolver address should resolve: %v", err)
	}
}

type closeTracker struct {
	io.ReadCloser
	closed *atomic.Bool
}

func (c closeTracker) Close() error {
	c.closed.Store(true)
	return c.ReadCloser.Close()
}

type trackingTransport struct {
	base   http.RoundTripper
	closed *atomic.Bool
}

func (t trackingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if resp != nil && resp.Body != nil {
		resp.Body = closeTracker{ReadCloser: resp.Body, closed: t.closed}
	}
	return resp, err
}

func testTLSClient(closed *atomic.Bool) *http.Client {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	return &http.Client{
		Timeout:   5 * time.Second,
		Transport: trackingTransport{base: transport, closed: closed},
	}
}

func collectResults(resChan <-chan string, done <-chan struct{}) []string {
	var results []string
	for {
		select {
		case res := <-resChan:
			results = append(results, res)
		case <-done:
			for {
				select {
				case res := <-resChan:
					results = append(results, res)
				default:
					return results
				}
			}
		}
	}
}

func TestSSLChecksClosesResponseBody(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	host, port, err := parseTarget(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	var closed atomic.Bool
	client := testTLSClient(&closed)
	resChan := make(chan string, 8)
	sslChecks(net.JoinHostPort(host, fmt.Sprintf("%d", port)), []int{443}, false, resChan, client)
	close(resChan)

	if !closed.Load() {
		t.Fatal("HTTP response body was not closed")
	}
}

func TestSSLChecksIPv4AndCustomPort(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	_, port, err := parseTarget(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	client := testTLSClient(&atomic.Bool{})
	resChan := make(chan string, 16)
	done := make(chan struct{})
	go func() {
		sslChecks("127.0.0.1", []int{port}, true, resChan, client)
		close(done)
	}()
	results := collectResults(resChan, done)
	if len(results) == 0 {
		t.Fatal("expected TLS certificate names from IPv4 target on custom port")
	}
	wantTarget := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	for _, res := range results {
		if !strings.HasPrefix(res, "[SSL-") {
			t.Fatalf("unexpected result %q", res)
		}
		if !strings.Contains(res, " "+wantTarget+" ") {
			t.Fatalf("result %q does not include port", res)
		}
	}
}

func TestSSLChecksPreservesPathQueryAndUserinfo(t *testing.T) {
	var gotURI atomic.Value
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotURI.Store(r.URL.RequestURI())
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	_, port, err := parseTarget(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	client := testTLSClient(&atomic.Bool{})
	target := fmt.Sprintf("https://user:pass@127.0.0.1:%d/foo?x=1", port)
	resChan := make(chan string, 16)
	done := make(chan struct{})
	go func() {
		sslChecks(target, []int{443}, false, resChan, client)
		close(done)
	}()
	results := collectResults(resChan, done)
	if len(results) == 0 {
		t.Fatal("expected TLS certificate names for URL with userinfo, path, and query")
	}
	if uri, _ := gotURI.Load().(string); uri != "/foo?x=1" {
		t.Fatalf("request URI = %q, want /foo?x=1", uri)
	}
}

func TestSSLChecksIPv6(t *testing.T) {
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	server.Listener = ln
	server.StartTLS()
	defer server.Close()

	_, port, err := parseTarget(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	client := testTLSClient(&atomic.Bool{})
	targets := []string{"::1", "[::1]", "::1:" + strconv.Itoa(port), "https://::1:" + strconv.Itoa(port)}
	for _, target := range targets {
		resChan := make(chan string, 16)
		done := make(chan struct{})
		go func() {
			ports := []int{port}
			sslChecks(target, ports, false, resChan, client)
			close(done)
		}()
		results := collectResults(resChan, done)
		if len(results) == 0 {
			t.Fatalf("expected TLS certificate names from IPv6 target %q", target)
		}
		for _, res := range results {
			if !strings.HasPrefix(res, "[SSL-") {
				t.Fatalf("unexpected result %q", res)
			}
			if !strings.Contains(res, " "+target+" ") {
				t.Fatalf("result %q does not include original IPv6 target %q", res, target)
			}
		}
	}
}
