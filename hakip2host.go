package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// parsePorts parses a comma-separated list of TCP ports.
func parsePorts(s string) ([]int, error) {
	parts := strings.Split(s, ",")
	ports := make([]int, 0, len(parts))
	seen := make(map[int]struct{}, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("empty port in %q", s)
		}
		port, err := strconv.Atoi(part)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid port %q", part)
		}
		if _, ok := seen[port]; ok {
			continue
		}
		seen[port] = struct{}{}
		ports = append(ports, port)
	}
	if len(ports) == 0 {
		return nil, fmt.Errorf("no ports specified")
	}
	return ports, nil
}

// legacyHTTPSURL matches the original sslChecks URL construction so path,
// query, and userinfo stay intact.
func legacyHTTPSURL(ip string) string {
	if strings.HasPrefix(ip, "http://") {
		return strings.Replace(ip, "http://", "https://", 1)
	}
	if !strings.HasPrefix(ip, "https://") {
		return "https://" + ip
	}
	return ip
}

func splitURLAuthority(rawURL string) (scheme, authority, suffix string) {
	scheme = ""
	rest := rawURL
	switch {
	case strings.HasPrefix(rawURL, "https://"):
		scheme = "https://"
		rest = rawURL[len("https://"):]
	case strings.HasPrefix(rawURL, "http://"):
		scheme = "http://"
		rest = rawURL[len("http://"):]
	}
	for i := 0; i < len(rest); i++ {
		if rest[i] == '/' || rest[i] == '?' || rest[i] == '#' {
			return scheme, rest[:i], rest[i:]
		}
	}
	return scheme, rest, ""
}

func splitUserinfo(authority string) (userinfo, hostport string) {
	if i := strings.LastIndex(authority, "@"); i >= 0 {
		return authority[:i+1], authority[i+1:]
	}
	return "", authority
}

// fixIPv6URL brackets bare IPv6 hosts so https://::1 is not parsed as host ":" port 1.
// Path, query, and userinfo are preserved.
func fixIPv6URL(rawURL string) string {
	scheme, authority, suffix := splitURLAuthority(rawURL)
	userinfo, hostport := splitUserinfo(authority)
	if hostport == "" || strings.HasPrefix(hostport, "[") {
		return rawURL
	}
	// Check host:port before ParseIP: some unbracketed IPv6:port strings are
	// also valid IPv6 addresses, and Go's URL parser treats them as host:port.
	if host, port, ok := splitUnbracketedIPv6Port(hostport); ok {
		return scheme + userinfo + net.JoinHostPort(host, strconv.Itoa(port)) + suffix
	}
	if ip := net.ParseIP(hostport); ip != nil && strings.Contains(hostport, ":") {
		return scheme + userinfo + "[" + hostport + "]" + suffix
	}
	return rawURL
}

func urlHasExplicitPort(rawURL string) bool {
	_, authority, _ := splitURLAuthority(rawURL)
	_, hostport := splitUserinfo(authority)
	if hostport == "" {
		return false
	}
	if _, _, ok := splitUnbracketedIPv6Port(hostport); ok {
		return true
	}
	if _, _, err := net.SplitHostPort(hostport); err == nil {
		return true
	}
	return false
}

func withURLPort(rawURL string, port int) string {
	scheme, authority, suffix := splitURLAuthority(rawURL)
	userinfo, hostport := splitUserinfo(authority)
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	} else if strings.HasPrefix(hostport, "[") && strings.HasSuffix(hostport, "]") {
		host = hostport[1 : len(hostport)-1]
	} else if h, _, ok := splitUnbracketedIPv6Port(hostport); ok {
		host = h
	}
	return scheme + userinfo + net.JoinHostPort(host, strconv.Itoa(port)) + suffix
}

func tlsRequestURL(ip string, port int, rewritePort bool) string {
	base := fixIPv6URL(legacyHTTPSURL(ip))
	if !rewritePort {
		return base
	}
	return withURLPort(base, port)
}

func sslDisplayTarget(ip string, port int, includePort bool) string {
	if !includePort {
		return ip
	}
	host := ip
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if net.ParseIP(host) == nil {
		return ip
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// parseTarget extracts a host and optional port from a stdin target.
// IPv6 addresses may be bare, bracketed, or include a scheme.
func parseTarget(raw string) (host string, port int, err error) {
	fixed := fixIPv6URL(legacyHTTPSURL(raw))
	u, parseErr := url.Parse(fixed)
	if parseErr != nil {
		return "", 0, parseErr
	}
	host = u.Hostname()
	if host == "" {
		return "", 0, fmt.Errorf("invalid target %q", raw)
	}
	if p := u.Port(); p != "" {
		port, err = strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 {
			return "", 0, fmt.Errorf("invalid port in %q", raw)
		}
	}
	return host, port, nil
}

func splitUnbracketedIPv6Port(s string) (string, int, bool) {
	i := strings.LastIndex(s, ":")
	if i <= 0 || i == len(s)-1 {
		return "", 0, false
	}
	host, portStr := s[:i], s[i+1:]
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, false
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() != nil {
		return "", 0, false
	}
	return host, port, true
}

// resolverAddress formats a DNS resolver address, bracketing IPv6 literals.
func resolverAddress(ip string, port int) string {
	ip = strings.TrimPrefix(ip, "[")
	ip = strings.TrimSuffix(ip, "]")
	return net.JoinHostPort(ip, strconv.Itoa(port))
}

// This function grabs the SSL certificate, then dumps the SAN and CommonName
func sslChecks(ip string, ports []int, includePort bool, resChan chan<- string, client *http.Client) {
	base := fixIPv6URL(legacyHTTPSURL(ip))
	if urlHasExplicitPort(base) {
		_, port, err := parseTarget(ip)
		if err != nil {
			return
		}
		sslCheckURL(ip, base, port, includePort, resChan, client)
		return
	}

	for _, port := range ports {
		rewritePort := port != 443
		sslCheckURL(ip, tlsRequestURL(ip, port, rewritePort), port, includePort, resChan, client)
	}
}

func sslCheckURL(ip, rawURL string, port int, includePort bool, resChan chan<- string, client *http.Client) {
	req, reqErr := http.NewRequest("HEAD", rawURL, nil)
	if reqErr != nil {
		return
	}

	resp, clientErr := client.Do(req)
	if clientErr != nil {
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)

	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		dnsNames := resp.TLS.PeerCertificates[0].DNSNames
		target := sslDisplayTarget(ip, port, includePort)
		for _, name := range dnsNames {
			resChan <- "[SSL-SAN] " + target + " " + string(name)
		}
		resChan <- "[SSL-CN] " + target + " " + resp.TLS.PeerCertificates[0].Subject.CommonName
	}
}

// Do a DNS PTR lookup on the IP
func dnsChecks(ip string, resChan chan<- string, resolver *net.Resolver) {
	lookup := ip
	trimmed := strings.TrimSpace(ip)
	// LookupAddr rejects bracketed IPv6 literals such as [::1].
	if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
		if host := trimmed[1 : len(trimmed)-1]; net.ParseIP(host) != nil {
			lookup = host
		}
	}

	addr, err := resolver.LookupAddr(context.Background(), lookup)
	if err != nil {
		return
	}

	for _, a := range addr {
		resChan <- "[DNS-PTR] " + ip + " " + a
	}
}

func worker(jobChan <-chan string, resChan chan<- string, wg *sync.WaitGroup, transport *http.Transport, client *http.Client, resolver *net.Resolver, ports []int, includePort bool) {
	defer wg.Done()

	for job := range jobChan {
		sslChecks(job, ports, includePort, resChan, client)
		dnsChecks(job, resChan, resolver)
	}

}
func main() {
	workers := flag.Int("t", 32, "numbers of threads")
	resolverIP := flag.String("r", "", "IP of DNS resolver for lookups")
	dnsProtocol := flag.String("protocol", "udp", "Protocol for DNS lookups (tcp or udp)")
	resolverPort := flag.Int("p", 53, "Port to bother the specified DNS resolver on")
	portsFlag := flag.String("ports", "443", "Comma-separated ports to check for TLS certificates")
	flag.Parse()

	ports, err := parsePorts(*portsFlag)
	if err != nil {
		log.Fatal(err)
	}
	includePort := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "ports" {
			includePort = true
		}
	})

	scanner := bufio.NewScanner(os.Stdin)
	jobChan := make(chan string)
	resChan := make(chan string)
	done := make(chan struct{})

	// Set up TLS transport
	var transport = &http.Transport{
		Dial: (&net.Dialer{
			Timeout: 5 * time.Second,
		}).Dial,
		TLSHandshakeTimeout: 5 * time.Second,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
	}

	// Set up HTTP client
	var client = &http.Client{
		Timeout:   time.Second * 10,
		Transport: transport,
	}

	// Set up DNS resolver
	var resolver *net.Resolver

	if *resolverIP != "" {
		resolverAddr := resolverAddress(*resolverIP, *resolverPort)
		resolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				d := net.Dialer{}
				return d.DialContext(ctx, *dnsProtocol, resolverAddr)
			},
		}
	}

	var wg sync.WaitGroup
	wg.Add(*workers)

	go func() {
		wg.Wait()
		close(done)
	}()

	for i := 0; i < *workers; i++ {

		go worker(jobChan, resChan, &wg, transport, client, resolver, ports, includePort)
	}

	go func() {
		for scanner.Scan() {
			jobChan <- scanner.Text()
		}
		if err := scanner.Err(); err != nil {
			log.Println(err)
		}
		close(jobChan)
	}()

	for {
		select {
		case <-done:
			return
		case res := <-resChan:
			if strings.HasSuffix(res, ".") {
				res = res[:len(res)-1]
			}
			fmt.Println(res)
		}
	}
}
