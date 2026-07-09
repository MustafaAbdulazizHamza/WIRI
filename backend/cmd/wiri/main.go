// Command wiri is the WIRI backend: it wires config, database, clients, the
// background scheduler, and the HTTP API.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/wiri/backend/internal/abuseipdb"
	"github.com/wiri/backend/internal/api"
	"github.com/wiri/backend/internal/config"
	"github.com/wiri/backend/internal/db"
	"github.com/wiri/backend/internal/pipeline"
	"github.com/wiri/backend/internal/scheduler"
	"github.com/wiri/backend/internal/wazuh"
)

func main() {
	cfgPath := flag.String("config", "config.yaml", "path to config.yaml")
	flag.Parse()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	database, err := db.Open(cfg.Server.DBPath)
	if err != nil {
		log.Fatalf("db: %v", err)
	}
	defer database.Close()
	repo := db.NewRepo(database)

	wz := wazuh.New(cfg.Wazuh)
	checker := abuseipdb.New(cfg.AbuseIPDB.APIKey)
	eval := pipeline.New(repo, checker, cfg.AbuseIPDB.ScoreThreshold)
	sched := scheduler.New(repo, wz, eval, cfg.Scheduler.IntervalMinutes,
		cfg.Scheduler.LookbackHours, cfg.AbuseIPDB.RecheckDays)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	sched.Start(ctx)

	handler := api.NewHandler(repo, func(c context.Context) { sched.RunScan(c) })
	router := api.NewRouter(handler, cfg.Server.AuthSecret)
	if cfg.Server.AuthSecret == "" {
		log.Println("wiri: WARNING auth disabled (no server.auth_secret / WIRI_SERVER_AUTH_SECRET)")
	} else {
		log.Println("wiri: shared-secret auth enabled")
	}

	addr := fmt.Sprintf("%s:%d", cfg.Server.Host, cfg.Server.Port)
	srv := &http.Server{Addr: addr, Handler: router}

	go func() {
		log.Printf("wiri: listening on %s (scan every %dm, lookback %dh)",
			addr, cfg.Scheduler.IntervalMinutes, cfg.Scheduler.LookbackHours)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http: %v", err)
		}
	}()

	<-ctx.Done()
	log.Println("wiri: shutting down")
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutCtx); err != nil {
		log.Printf("shutdown: %v", err)
	}
	_ = os.Stdout.Sync()
}
