package main

import (
	"bytes"
	"io"
	"net/http"
	"time"
)

// A quota error may follow a flushed response.created in a separate read.
// Only hold a partial event or non-output preamble, never a visible delta.
// After the grace period the pending read belongs to the normal stream.
func stageCodexSSE(body io.ReadCloser, model string) (io.ReadCloser, []byte) {
	var chunk [4096]byte
	n, err := body.Read(chunk[:])
	staged := &stagedCodexBody{ReadCloser: body, prefix: bytes.NewReader(chunk[:n]), readErr: err}
	var framer sseFramer
	offset := 0
	var timer *time.Timer
	for {
		for offset < n {
			event, advance, ok := framer.next(chunk[offset:n])
			if !ok {
				break
			}
			offset += advance
			kind, data := parseSSEEvent(event)
			if len(data) == 0 {
				continue
			}
			if kind == "" {
				kind = codexEventType(data)
			}
			switch kind {
			case "response.created", "response.in_progress", "keepalive":
				continue
			case "error", "response.failed":
				if isServerOverloadedError(data) || codexSeatQuota(data) || astraAudioRejected(model, data) {
					return staged, data
				}
			}
			return staged, nil
		}
		if err != nil || n == len(chunk) || n == 0 {
			return staged, nil
		}
		if timer == nil {
			timer = time.NewTimer(250 * time.Millisecond)
			defer timer.Stop()
		}
		pending := make(chan stagedRead, 1)
		go func(dst []byte) { m, e := body.Read(dst); pending <- stagedRead{dst[:m], e} }(chunk[n:])
		select {
		case read := <-pending:
			n += len(read.data)
			err = read.err
			staged.readErr = err
			staged.prefix.Reset(chunk[:n])
			if len(read.data) == 0 {
				return staged, nil
			}
		case <-timer.C:
			staged.pending = pending
			return staged, nil
		}
	}
}

type stagedRead struct {
	data []byte
	err  error
}

type stagedCodexBody struct {
	io.ReadCloser
	prefix  *bytes.Reader
	pending <-chan stagedRead
	readErr error
}

func (b *stagedCodexBody) Read(p []byte) (int, error) {
	if b.prefix.Len() == 0 && b.pending != nil {
		read := <-b.pending
		b.pending = nil
		b.prefix.Reset(read.data)
		b.readErr = read.err
	}
	if b.prefix.Len() > 0 {
		return b.prefix.Read(p)
	}
	if b.readErr != nil {
		return 0, b.readErr
	}
	return b.ReadCloser.Read(p)
}

func isCodexErrorEvent(kind string, data []byte) bool {
	if kind == "" {
		kind = codexEventType(data)
	}
	return kind == "error" || kind == "response.failed"
}

func clearShedRetryHeaders(headers http.Header) {
	headers.Del("Retry-After")
	headers.Del("Retry-After-Ms")
}
