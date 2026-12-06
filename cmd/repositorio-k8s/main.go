// Command repositorio-k8s provides the controller and node agent for Kubernetes SBOM synchronization.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/rexops/repositorio-k8s/internal/agent"
	"github.com/rexops/repositorio-k8s/internal/config"
	"github.com/rexops/repositorio-k8s/internal/controller"
)

var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		printUsage(stderr)
		return errors.New("missing subcommand")
	}

	switch args[0] {
	case "-h", "--help", "help":
		printUsage(stdout)
		return nil
	case "version":
		_, err := fmt.Fprintf(stdout, "repositorio-k8s %s\n", version)
		return err
	case "controller", "agent":
		cfg, err := config.LoadFromEnv()
		if err != nil {
			return err
		}
		mode := config.Mode(args[0])
		if err := cfg.Validate(mode); err != nil {
			return err
		}
		logger := slog.New(slog.NewJSONHandler(stderr, nil))
		if mode == config.ModeController {
			return controller.New(cfg, logger).Run(ctx)
		}
		return agent.New(cfg, logger).Run(ctx)
	default:
		printUsage(stderr)
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: repositorio-k8s <controller|agent|version>")
}
