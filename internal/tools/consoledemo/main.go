// Command consoledemo starts the console with the sample data of
// internal/console/demo, to look at pages and to test them without machines,
// keys or a database.
//
// It is for the people who build Provaset. It listens on a loopback address
// and takes no other one, every page says that its data is invented, and the
// provaset binary does not contain it.
//
//	go run ./internal/tools/consoledemo
//	go run ./internal/tools/consoledemo --port 8099
//	go run ./internal/tools/consoledemo --unread    its checks as if nobody had read them, and as if they lie
//
// Then open http://localhost:8041/demo and choose an estate.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"provaset/internal/console/demo"
	"provaset/internal/console/web"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stderr); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "consoledemo:", err)
		}
		os.Exit(2)
	}
}

// run serves until ctx ends. It writes one line with the address when it is
// ready.
func run(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("consoledemo", flag.ContinueOnError)
	fs.SetOutput(out)
	port := fs.Int("port", 8041, "port on 127.0.0.1. 0 picks a free one")
	pictures := fs.Bool("pictures", false, "the sample as the pictures of the README show it: nobody has read or approved anything")
	verbose := fs.Bool("v", false, "log every request")
	unread := fs.Bool("unread", false, "show the checks as if nobody had read them, and as if they lie")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q. The address cannot be chosen: it is always 127.0.0.1", fs.Arg(0))
	}
	if *pictures {
		demo.ForPictures()
	}
	// The address is written here and nowhere else.
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(*port)))
	if err != nil {
		return err
	}
	addr := ln.Addr().(*net.TCPAddr)
	host := net.JoinHostPort("localhost", strconv.Itoa(addr.Port))
	level := slog.LevelWarn
	if *verbose {
		level = slog.LevelInfo
	}
	console, err := web.New(web.Options{
		Services:  demo.Services(demo.New(demo.Options{Unread: *unread})),
		PublicURL: &url.URL{Scheme: "http", Host: host},
		Log:       slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: level})),
		Now:       func() time.Time { return demo.Now },
		Sample:    demo.Notice,
		IdleLimit: 30 * time.Minute, SessionLimit: 8 * time.Hour, ReportDays: 400, AuditDays: 400, ScanReportDays: 400,
	})
	if err != nil {
		ln.Close()
		return err
	}
	estates := demo.NewServer(console.Handler())
	estates.Unread = *unread
	srv := &http.Server{Handler: estates, ReadHeaderTimeout: 10 * time.Second}
	fmt.Fprintf(out, "sample data is ready at http://%s/demo\n", host)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	grace, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	return srv.Shutdown(grace)
}
