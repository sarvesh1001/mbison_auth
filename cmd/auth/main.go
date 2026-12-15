// cmd/auth/main.go
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/bhavikachhabra/mbison-auth/internal/factory"
)

func main() {
	ctx := context.Background()
	f, err := factory.New(ctx)
	if err != nil {
		slog.Error("failed to initialize mbison-auth", "err", err)
		os.Exit(1)
	}
	defer f.Close()

	srv := &http.Server{
		Addr:         fmt.Sprintf(":%d", f.Config().Port),
		Handler:      f.Router(),
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	go func() {
		slog.Info("mbison-auth listening", "addr", srv.Addr, "env", f.Config().Env)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("server failed", "err", err)
			os.Exit(1)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	shutCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutCtx)
}