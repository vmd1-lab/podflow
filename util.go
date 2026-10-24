package main

import (
	"fmt"
	"os"
	"time"
)

// logf writes a diagnostic line to stderr. Flow lines go to stdout; promtail drops anything on the pod's
// log stream that is not a JSON object, so these never reach Loki.
func logf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "%s podflow: %s\n", time.Now().UTC().Format("2006-01-02T15:04:05Z"), fmt.Sprintf(format, args...))
}
