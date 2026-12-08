// Command artex-replay re-runs an ARTEX PoC bundle outside ARTEX, so a triager
// (or the range scorer) can re-find a reported bug with no access to the
// session that found it.
//
//	artex-replay validate poc.json
//	artex-replay run poc.json [--proxy URL] [--ca ca.pem] [--header 'K: V'] [--var k=v] [--json] [--out result.json]
//
// Exit status: 0 = REPRODUCED, 1 = any other verdict, 2 = usage/validation error.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/bcyw/artex/replay"
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	if len(os.Args) < 3 {
		usage()
	}
	cmd, path := os.Args[1], os.Args[2]
	raw, err := os.ReadFile(path)
	if err != nil {
		fail(2, "read %s: %v", path, err)
	}
	b, err := replay.Parse(raw)
	if err != nil {
		fail(2, "%v", err)
	}
	switch cmd {
	case "validate":
		fmt.Printf("valid: %q, %d setup, %d steps, %d assertions, control=%v, runs=%d\n",
			b.Title, len(b.Setup), len(b.Steps), len(b.Assert), b.Control != nil, b.Runs)
		for _, w := range b.Lint() {
			fmt.Println("  lint:", w)
		}
		os.Exit(0)
	case "run":
	default:
		usage()
	}
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	proxy := fs.String("proxy", os.Getenv("ARTEX_REPLAY_PROXY"), "proxy URL for every request")
	ca := fs.String("ca", "", "extra CA certificate (PEM) to trust")
	insecure := fs.Bool("insecure", false, "skip TLS verification (lab targets only)")
	asJSON := fs.Bool("json", false, "print the full result as JSON")
	out := fs.String("out", "", "also write the full JSON result here")
	timeout := fs.Duration("timeout", 5*time.Minute, "overall timeout")
	watchFile := fs.String("watch-file", "", "file of strings (one per line) to detect in full response bodies (range scoring)")
	var headers, vars multi
	fs.Var(&headers, "header", "extra header 'Name: value' on every request (repeatable)")
	fs.Var(&vars, "var", "override a bundle variable k=v (repeatable)")
	_ = fs.Parse(os.Args[3:])

	opt := replay.Options{Proxy: *proxy, InsecureTLS: *insecure, ExtraHeaders: map[string]string{}, Vars: map[string]string{}}
	if *ca != "" {
		pem, err := os.ReadFile(*ca)
		if err != nil {
			fail(2, "ca: %v", err)
		}
		opt.CACertPEM = pem
	}
	for _, h := range headers {
		k, v, ok := strings.Cut(h, ":")
		if !ok {
			fail(2, "bad --header %q", h)
		}
		opt.ExtraHeaders[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	for _, kv := range vars {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			fail(2, "bad --var %q", kv)
		}
		opt.Vars[k] = v
	}
	if *watchFile != "" {
		wb, err := os.ReadFile(*watchFile)
		if err != nil {
			fail(2, "watch-file: %v", err)
		}
		for _, l := range strings.Split(string(wb), "\n") {
			if l = strings.TrimSpace(l); l != "" {
				opt.Watch = append(opt.Watch, l)
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	res := replay.Run(ctx, b, opt)
	full, _ := json.MarshalIndent(res, "", "  ")
	if *out != "" {
		_ = os.WriteFile(*out, full, 0o644)
	}
	if *asJSON {
		fmt.Println(string(full))
	} else {
		fmt.Printf("%s  %s\n", res.Verdict, res.Reason)
		for _, r := range res.Runs {
			fmt.Printf("  run %d: pass=%v", r.Run, r.Pass)
			for _, a := range r.Asserts {
				if !a.Pass {
					fmt.Printf("  [fail #%d: %s]", a.Index, a.Detail)
				}
			}
			fmt.Println()
		}
		if res.Control != nil {
			fmt.Printf("  control: satisfied-assertions=%v (must be false)\n", res.Control.Pass)
		}
	}
	if res.Verdict == replay.Reproduced {
		os.Exit(0)
	}
	os.Exit(1)
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: artex-replay validate|run poc.json [--proxy URL] [--ca PEM] [--header 'K: V'] [--var k=v] [--json] [--out FILE]")
	os.Exit(2)
}

func fail(code int, f string, a ...any) {
	fmt.Fprintf(os.Stderr, "artex-replay: "+f+"\n", a...)
	os.Exit(code)
}
