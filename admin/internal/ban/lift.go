package ban

import (
	"context"
	"errors"
	"slices"
)

// errNoList: the ban list was asked for, and there is no table to ask.
var errNoList = errors.New("the ban list is not available")

// LiftAuto lifts the automatic bans pick names, and returns them as they were.
// An operator's own ban stays, whatever pick says of it.
//
// For a rule that banned the wrong clients -- a path of the site's own among
// the traps -- where one lift at a time is a button for each of thousands.
//
// What was lifted before an error is returned with it.
func (m *Manager) LiftAuto(ctx context.Context, pick func(Entry) bool) ([]Entry, error) {
	if m == nil || m.DB == nil {
		return nil, errNoList
	}
	out, err := m.liftAuto(ctx, pick)
	if len(out) > 0 {
		m.reloadMirror()
		m.markDirty()
		m.requestFlush()
	}
	return out, err
}

// liftAuto is LiftAuto's part in the table and the kept bans.  No kept ban
// becomes a row while it is under way (placeMu).
func (m *Manager) liftAuto(ctx context.Context, pick func(Entry) bool) ([]Entry, error) {
	m.placeMu.Lock()
	defer m.placeMu.Unlock()
	list, err := m.List(ctx)
	if err != nil {
		return nil, err
	}
	var out []Entry
	for _, e := range list {
		if !isOperatorRow(e.BannedBy, e.Source) && pick(e) {
			out = append(out, e)
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	// As Remove: during a schema update a row is lifted now, and deleted when
	// the lock is free.
	holding := m.DB.WritesHeld()
	if !holding {
		if out, err = m.deleteAuto(ctx, out); len(out) == 0 {
			return nil, err
		}
	}
	if holding {
		m.setLifted(func(ids map[int64]bool) {
			for _, e := range out {
				if !e.Held {
					ids[e.ID] = true
				}
			}
		})
	}
	// The automatic bans kept on the same keys go with the rows.
	keys := map[[3]string]bool{}
	for _, e := range out {
		keys[[3]string{e.IP, e.JA4, e.Scope}] = true
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.held = slices.DeleteFunc(m.held, func(h heldBan) bool {
		return !isOperatorRow(h.bannedBy, h.source) && keys[[3]string{h.ip, h.ja4, h.scope}]
	})
	return out, err
}

// deleteAuto deletes the rows of list from the table, a few hundred to a
// statement, and returns the part of it that was asked for before an error.
// The statement names automatic rows only: an operator who put a ban of their
// own on one of the clients meanwhile keeps it.
func (m *Manager) deleteAuto(ctx context.Context, list []Entry) (gone []Entry, err error) {
	for len(list) > 0 {
		chunk := list[:min(500, len(list))]
		list = list[len(chunk):]
		var ids []int64
		for _, e := range chunk {
			if !e.Held {
				ids = append(ids, e.ID)
			}
		}
		if len(ids) > 0 {
			if err := m.DB.Gorm.WithContext(ctx).Exec(`DELETE FROM unmask_ban WHERE id IN ? AND `+notOperator, ids, SourceManual).Error; err != nil {
				return gone, err
			}
		}
		gone = append(gone, chunk...)
	}
	return gone, nil
}
