package main

import (
	"bufio"
	"io"
	"sync"
)

// lineWriter is the one stdout stream of the process: the core agent and every tailnet worker write flow
// lines to it. json.Encoder writes each line with a single Write, so under the mutex lines never interleave.
type lineWriter struct {
	mu sync.Mutex
	w  *bufio.Writer
}

func newLineWriter(w io.Writer) *lineWriter { return &lineWriter{w: bufio.NewWriterSize(w, 64<<10)} }

func (l *lineWriter) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(b)
}

func (l *lineWriter) Flush() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Flush()
}
