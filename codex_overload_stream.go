package main

import (
	"bytes"
	"io"
	"net/http"
)

// stageCodexSSE checks the first read for a shed without delaying a flushed
// preamble. Once that read goes to the client, errors are delivered in-band.
func stageCodexSSE(body io.ReadCloser) (io.ReadCloser, []byte) {
	var chunk [4096]byte
	n, err := body.Read(chunk[:])
	prefix := chunk[:n]
	staged := &stagedCodexBody{ReadCloser: body, prefix: bytes.NewReader(prefix), readErr: err}
	var framer sseFramer
	for len(prefix) > 0 {
		event, advance, ok := framer.next(prefix)
		if !ok {
			break
		}
		prefix = prefix[advance:]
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
			if isServerOverloadedError(data) || codexSeatQuota(data) {
				return staged, data
			}
		}
		break
	}
	return staged, nil
}

type stagedCodexBody struct {
	io.ReadCloser
	prefix  *bytes.Reader
	readErr error
}

func (b *stagedCodexBody) Read(p []byte) (int, error) {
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
