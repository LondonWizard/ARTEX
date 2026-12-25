// artex-netns-proxy is the per-session recording/scope-gate proxy. The broker
// starts it only after joining the session network namespace, so its direct
// upstream dials inherit that namespace's one scoped veth and cannot use the
// host NIC. It is not a standalone host proxy and has no upstream-proxy flag.
package main

import (
	"flag"
	"log"
	"net"
	"strings"

	"github.com/bcyw/artex/scopegate"
	"github.com/bcyw/artex/traffic"
)

func main() {
	addr := flag.String("addr", "", "guest-netns listen host:port (required)")
	dir := flag.String("dir", "", "private per-session capture directory (required)")
	scope := flag.String("scope", "", "comma-separated owned public IPv4 CIDRs (required)")
	owner := flag.String("owner", "", "durable scope owner (required)")
	flag.Parse()
	if *addr == "" || *dir == "" || *scope == "" || *owner == "" {
		log.Fatal("addr, dir, scope, and owner are required")
	}
	host, _, err := net.SplitHostPort(*addr)
	if err != nil || net.ParseIP(host) == nil {
		log.Fatal("addr must be a numeric guest IP host:port")
	}
	g := scopegate.New()
	g.SetStrict(true)
	g.SetEnabled(true)
	g.SetPrefixCaps(24, 128)
	g.SetUserAgent("")
	var entries []scopegate.Entry
	for _, token := range strings.Split(*scope, ",") {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		ip, network, err := net.ParseCIDR(token)
		if err != nil || ip.To4() == nil {
			log.Fatalf("invalid IPv4 scope %q", token)
		}
		entries = append(entries, scopegate.Entry{Kind: "cidr", Value: network.String(), Owner: *owner})
	}
	if err := g.LoadStrict(entries); err != nil {
		log.Fatalf("strict scope load: %v", err)
	}
	tr, err := traffic.Open(*dir, *addr)
	if err != nil {
		log.Fatalf("recording proxy open: %v", err)
	}
	defer tr.Close()
	tr.SetGate(g)
	log.Printf("per-session recording proxy listening on %s with %d owned CIDRs", *addr, len(entries))
	if err := tr.Start(); err != nil {
		log.Fatalf("recording proxy: %v", err)
	}
}
