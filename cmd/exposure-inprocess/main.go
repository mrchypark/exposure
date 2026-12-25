package main

import (
	"log/slog"
	"os"

	"github.com/mrchypark/exposure/pkg/exposure"
)

func main() {
	if err := exposure.Run(openInProcessBackend); err != nil {
		slog.Error("exposure-inprocess stopped", "error", err)
		os.Exit(1)
	}
}
