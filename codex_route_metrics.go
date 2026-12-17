package main

// Count decisions, not completed turns: a WebSocket can carry many turns.
// Protected by poolState.mu. No principal, prompt or conversation data is stored.
type codexRouteCounts struct{ New, Affinity, Fallback int64 }

func (p *poolState) recordPickLocked(a *Account, affinity, fallback bool) *Account {
	if a == nil || a.Type != AccountTypeCodex {
		return a
	}
	if p.routeCounts == nil {
		p.routeCounts = make(map[string]codexRouteCounts)
	}
	c := p.routeCounts[a.ID]
	switch {
	case affinity:
		c.Affinity++
	case fallback:
		c.Fallback++
	default:
		c.New++
	}
	p.routeCounts[a.ID] = c
	return a
}
