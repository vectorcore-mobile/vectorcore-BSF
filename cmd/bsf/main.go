// Command bsf runs the bootstrapping server function.
//
// ref: vectorcore-TAS cmd/tas/main.go (same flags and start-up order).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"vectorcore-bsf/api"
	"vectorcore-bsf/internal/bsf"
	"vectorcore-bsf/internal/config"
	"vectorcore-bsf/internal/diameter/codec"
	"vectorcore-bsf/internal/logs"
	"vectorcore-bsf/internal/mgmt"
)

var (
	version   = "dev"
	buildDate = "unknown"
)

// cleanEvery is how often expired sessions and challenges are forgotten; they are not used after their end in any case.
const cleanEvery = time.Minute

func main() {
	path := flag.String("c", "", "configuration file")
	debug := flag.Bool("d", false, "log to the console as well")
	showVersion := flag.Bool("v", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Printf("bsf %s (built %s)\n", version, buildDate)
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *path, *debug, nil); err != nil {
		fmt.Fprintln(os.Stderr, "bsf:", err)
		os.Exit(1)
	}
}

// openLog opens the log file for appending, and makes its directory if needed.
func openLog(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("log.file: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640)
	if err != nil {
		return nil, fmt.Errorf("log.file: %w", err)
	}
	return f, nil
}

// run runs the BSF until ctx ends. started, if not nil, gets the addresses in use.
func run(ctx context.Context, path string, debug bool, started func(ub, api string)) error {
	if path == "" {
		return errors.New("-c: a configuration file is required")
	}
	settings := config.NewManager(config.ManagerOptions{Path: path, New: func() config.File { return &bsf.Config{} },
		Locked: []string{"api"}, Restart: bsf.RestartPaths})
	f, err := settings.Load()
	if err != nil {
		return err
	}
	cfg := f.(*bsf.Config)
	level := new(slog.LevelVar)
	level.Set(cfg.Log.LevelValue())
	recent := logs.NewRing(cfg.Log.Recent)
	handlers := []slog.Handler{recent.Handler(level)}
	if debug {
		handlers = append(handlers, slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	}
	if *cfg.Log.File != "" {
		f, err := openLog(*cfg.Log.File)
		if err != nil {
			return err
		}
		defer f.Close()
		handlers = append(handlers, slog.NewJSONHandler(f, &slog.HandlerOptions{Level: level}))
	}
	log := slog.New(slog.NewMultiHandler(handlers...))
	settings.SetLog(log)

	set, err := cfg.Settings()
	if err != nil {
		return err
	}
	// The connections and the server need each other: the server answers what comes over them (Zn), and asks the HSS
	// through them (Zh).
	var server *bsf.Server
	pool, err := cfg.NewPool(func(m *codec.Message) *codec.Message { return server.Handle(m) }, log)
	if err != nil {
		return err
	}
	hss, err := cfg.NewZh(pool)
	if err != nil {
		return err
	}
	server = bsf.New(cfg.Diameter.LocalFQDN, cfg.Diameter.LocalRealm, set, hss, log)
	warn := func(s bsf.Settings) {
		if len(s.NAFs) == 0 {
			log.Warn("zn.nafs is empty: no application server gets keys")
		}
	}
	warn(set)
	settings.OnApply(func(f config.File) error {
		c := f.(*bsf.Config)
		s, err := c.Settings()
		if err != nil {
			return err
		}
		server.Apply(s)
		warn(s)
		level.Set(c.Log.LevelValue())
		return nil
	})
	settings.ReloadOnHUP(ctx)

	ln, err := net.Listen("tcp", cfg.Ub.Listen)
	if err != nil {
		return fmt.Errorf("ub: %w", err)
	}
	role := api.BSF{Version: version, BuildDate: buildDate, StartedAt: time.Now(), UbListen: ln.Addr().String(), Server: server,
		Diameter: pool, Logs: recent, Settings: settings}
	h, _ := mgmt.New(mgmt.Options{Title: "VectorCore BSF", Version: version, Metrics: role.Metrics, Register: role.Register})
	srv, err := mgmt.Start(cfg.API.Listen, h, cfg.API.Limits(), log)
	if err != nil {
		_ = ln.Close()
		return err
	}

	diaCtx, diaStop := context.WithCancel(context.Background())
	defer diaStop()
	diaDone := make(chan struct{})
	go func() { pool.Start(diaCtx); close(diaDone) }()

	ub := &http.Server{Handler: server, ReadTimeout: time.Duration(cfg.Ub.ReadTimeout), IdleTimeout: time.Duration(cfg.Ub.IdleTimeout),
		ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelDebug)}
	failed := make(chan error, 1)
	go func() {
		if err := ub.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			failed <- fmt.Errorf("ub: %w", err)
		}
	}()
	log.Info("bsf started", "version", version, "ub", ln.Addr().String(), "api", srv.Addr(), "names", set.Names)
	if started != nil {
		started(ln.Addr().String(), srv.Addr())
	}

	tick := time.NewTicker(cleanEvery)
	defer tick.Stop()
	for err == nil && ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case err = <-failed:
			log.Error("bsf fails", "err", err)
		case <-tick.C:
			server.Clean()
		}
	}
	log.Info("bsf stopping")
	c, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.ShutdownTimeout))
	defer cancel()
	_ = srv.Stop(c)
	_ = ub.Shutdown(c)
	diaStop()
	select {
	case <-diaDone:
	case <-c.Done():
	}
	return err
}
