// Command claimshield-risk runs the Go implementation of the ClaimShield risk,
// compliance and investigation API. It serves the same HTTP contract as
// python-risk (uvicorn api:app) and can run alongside it.
//
// Configuration (flags override environment variables):
//
//	-addr     CLAIMSHIELD_ADDR         listen address (default 127.0.0.1:8001)
//	-samples  CLAIMSHIELD_SAMPLES_DIR  folder of synthetic .edi samples
//	                                   (default: nearest "samples" folder above the working directory)
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"claimshield/gorisk/internal/api"
)

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// findSamples walks up from the working directory looking for the repository's samples folder.
func findSamples() string {
	dir, err := os.Getwd()
	if err != nil {
		return "samples"
	}
	for {
		candidate := filepath.Join(dir, "samples")
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			return candidate
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "samples"
		}
		dir = parent
	}
}

type loggingWriter struct {
	http.ResponseWriter
	status int
}

func (w *loggingWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		lw := &loggingWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(lw, r)
		log.Printf("%s %s %d %s", r.Method, r.URL.Path, lw.status, time.Since(start).Round(time.Microsecond))
	})
}

func main() {
	addr := flag.String("addr", envOr("CLAIMSHIELD_ADDR", "127.0.0.1:8001"), "listen address")
	samples := flag.String("samples", os.Getenv("CLAIMSHIELD_SAMPLES_DIR"), "samples folder")
	flag.Parse()
	if *samples == "" {
		*samples = findSamples()
	}

	srv, err := api.New(*samples)
	if err != nil {
		log.Fatalf("startup failed: %v", err)
	}
	httpServer := &http.Server{Addr: *addr, Handler: logRequests(srv), ReadHeaderTimeout: 10 * time.Second}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdown)
	}()

	log.Printf("ClaimShield Go risk engine listening on http://%s (samples: %s)", *addr, srv.SamplesDir())
	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
