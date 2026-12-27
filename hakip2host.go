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

// parseTarget extracts a host and optional port from a stdin target.
// IPv6 addresses may be bare, bracketed, or include a scheme.
func parseTarget(raw string) (host string, port int, err error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	if s == "" {
		return "", 0, fmt.Errorf("empty target")
	}

	if strings.HasPrefix(s, "[") {
		if h, p, splitErr := net.SplitHostPort(s); splitErr == nil {
			port, err = strconv.Atoi(p)
			if err != nil || port < 1 || port > 65535 {
				return "", 0, fmt.Errorf("invalid port in %q", raw)
			}
			return h, port, nil
		}
		s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
		if s == "" {
			return "", 0, fmt.Errorf("invalid target %q", raw)
		}
		return s, 0, nil
	}

	if h, p, splitErr := net.SplitHostPort(s); splitErr == nil {
		port, err = strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 {
			return "", 0, fmt.Errorf("invalid port in %q", raw)
		}
		return h, port, nil
	}

	// Go's URL parser accepts unbracketed IPv6 with a port, e.g. https://::1:8443.
	// Keep that previously working input. Check this before ParseIP, because some
	// of those strings are also valid IPv6 addresses (for example ::1:8443).
	if host, port, ok := splitUnbracketedIPv6Port(s); ok {
		return host, port, nil
	}

	if ip := net.ParseIP(s); ip != nil {
		return s, 0, nil
	}

	return s, 0, nil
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

// tlsURL builds an HTTPS URL, bracketing IPv6 hosts so the default port is not
// misparsed (for example https://::1 would otherwise be read as host ":" port 1).
func tlsURL(host string, port int) string {
	return "https://" + net.JoinHostPort(host, strconv.Itoa(port))
}

// resolverAddress formats a DNS resolver address, bracketing IPv6 literals.
func resolverAddress(ip string, port int) string {
	ip = strings.TrimPrefix(ip, "[")
	ip = strings.TrimSuffix(ip, "]")
	return net.JoinHostPort(ip, strconv.Itoa(port))
}

func portsForTarget(explicitPort int, defaultPorts []int) []int {
	if explicitPort != 0 {
		return []int{explicitPort}
	}
	return defaultPorts
}

// This function grabs the SSL certificate, then dumps the SAN and CommonName
func sslChecks(ip string, ports []int, resChan chan<- string, client *http.Client) {
	host, explicitPort, err := parseTarget(ip)
	if err != nil {
		return
	}

	for _, port := range portsForTarget(explicitPort, ports) {
		sslCheckPort(ip, host, port, resChan, client)
	}
}

func sslCheckPort(ip, host string, port int, resChan chan<- string, client *http.Client) {
	req, reqErr := http.NewRequest("HEAD", tlsURL(host, port), nil)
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
		for _, name := range dnsNames {
			resChan <- "[SSL-SAN] " + ip + " " + string(name)
		}
		resChan <- "[SSL-CN] " + ip + " " + resp.TLS.PeerCertificates[0].Subject.CommonName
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

func worker(jobChan <-chan string, resChan chan<- string, wg *sync.WaitGroup, transport *http.Transport, client *http.Client, resolver *net.Resolver, ports []int) {
	defer wg.Done()

	for job := range jobChan {
		sslChecks(job, ports, resChan, client)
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

		go worker(jobChan, resChan, &wg, transport, client, resolver, ports)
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
