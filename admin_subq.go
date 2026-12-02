package main

import (
	"net/http"
	"strings"
)

func (h *proxyHandler) serveSubQAdmin(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/admin/subq")
	if path == "" {
		path = "/"
	}
	switch {
	case path == "/" && r.Method == http.MethodGet:
		h.handleAPIKeyList(w, AccountTypeSubQ)
	case path == "/add" && r.Method == http.MethodPost:
		h.handleSubQAdd(w, r)
	case strings.HasSuffix(path, "/remove") && r.Method == http.MethodPost:
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/"), "/remove")
		h.handleAPIKeyRemove(w, AccountTypeSubQ, id)
	default:
		http.NotFound(w, r)
	}
}

func (h *proxyHandler) handleSubQAdd(w http.ResponseWriter, r *http.Request) {
	apiKey, ok := readAdmissionKey(w, r)
	if !ok {
		return
	}
	h.handleCatalogKeyAdd(w, r, "SubQ", NewSubQProvider(h.cfg.subqBase), apiKey)
}
