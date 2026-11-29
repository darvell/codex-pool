package main

import (
	"sync"
	"time"

	"github.com/coder/websocket"
)

const (
	codexUpstreamMaxIdle   = 2
	codexUpstreamMaxAge    = 30 * time.Minute
	codexUpstreamIdleLimit = 90 * time.Second
)

// codexPooledSocket is an upstream Codex websocket that finished a turn and
// can carry another one. Response ids minted on it are only valid there.
type codexPooledSocket struct {
	conn           *websocket.Conn
	accountID      string
	subprotocols   []string
	conversationID string
	created        time.Time
	idleAt         time.Time
}

type codexUpstreamPool struct {
	mu        sync.Mutex
	byAccount map[string][]*codexPooledSocket
}

func newCodexUpstreamPool() *codexUpstreamPool {
	return &codexUpstreamPool{byAccount: map[string][]*codexPooledSocket{}}
}

func (h *proxyHandler) codexUpstreamSockets() *codexUpstreamPool {
	if h == nil {
		return nil
	}
	h.codexSocketsMu.Lock()
	defer h.codexSocketsMu.Unlock()
	if h.codexSockets == nil {
		h.codexSockets = newCodexUpstreamPool()
	}
	return h.codexSockets
}

func (h *proxyHandler) takeCodexUpstream(account *Account, conversationID string) *codexPooledSocket {
	pool := h.codexUpstreamSockets()
	if pool == nil || account == nil {
		return nil
	}
	return pool.take(account.ID, conversationID)
}

func (h *proxyHandler) parkCodexUpstream(account *Account, conversationID string, subprotocols []string, conn *websocket.Conn) {
	pool := h.codexUpstreamSockets()
	if pool == nil || account == nil || conn == nil {
		if conn != nil {
			conn.CloseNow()
		}
		return
	}
	pool.put(account.ID, conversationID, subprotocols, conn)
}

func (p *codexUpstreamPool) take(accountID, conversationID string) *codexPooledSocket {
	if p == nil || accountID == "" {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	sockets := p.liveLocked(accountID)
	if len(sockets) == 0 {
		delete(p.byAccount, accountID)
		return nil
	}
	index := 0
	for i, socket := range sockets {
		if conversationID != "" && socket.conversationID == conversationID {
			index = i
			break
		}
	}
	chosen := sockets[index]
	p.byAccount[accountID] = append(sockets[:index], sockets[index+1:]...)
	if len(p.byAccount[accountID]) == 0 {
		delete(p.byAccount, accountID)
	}
	return chosen
}

func (p *codexUpstreamPool) put(accountID, conversationID string, subprotocols []string, conn *websocket.Conn) {
	if conn == nil {
		return
	}
	if p == nil || accountID == "" {
		conn.CloseNow()
		return
	}
	now := time.Now()
	socket := &codexPooledSocket{
		conn:           conn,
		accountID:      accountID,
		subprotocols:   append([]string(nil), subprotocols...),
		conversationID: conversationID,
		created:        now,
		idleAt:         now,
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	sockets := p.liveLocked(accountID)
	if len(sockets) >= codexUpstreamMaxIdle {
		oldest := sockets[0]
		sockets = sockets[1:]
		oldest.conn.CloseNow()
	}
	p.byAccount[accountID] = append(sockets, socket)
}

func (p *codexUpstreamPool) liveLocked(accountID string) []*codexPooledSocket {
	now := time.Now()
	var live []*codexPooledSocket
	for _, socket := range p.byAccount[accountID] {
		if socket == nil || socket.conn == nil || now.Sub(socket.created) > codexUpstreamMaxAge || now.Sub(socket.idleAt) > codexUpstreamIdleLimit {
			if socket != nil && socket.conn != nil {
				socket.conn.CloseNow()
			}
			continue
		}
		live = append(live, socket)
	}
	return live
}
