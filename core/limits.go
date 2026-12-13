package core

import "fmt"

// Defaults are protocol-safety defaults, not hard protocol ceilings. An
// embedding may lower them per repository or raise them below the absolute
// sanity bound.
const (
	DefaultMaxRecords     = 1_000_000
	DefaultMaxExportBytes = 64 << 20
	DefaultMaxImportBytes = 64 << 20
	absoluteMaxRecords    = 10_000_000
)

// Limits bounds one repository. Zero values select the default.
type Limits struct {
	MaxRecords     int
	MaxExportBytes int
	MaxImportBytes int
}

func defaultLimits() Limits {
	return Limits{MaxRecords: DefaultMaxRecords, MaxExportBytes: DefaultMaxExportBytes, MaxImportBytes: DefaultMaxImportBytes}
}

func (l Limits) normalized() (Limits, error) {
	if l.MaxRecords == 0 {
		l.MaxRecords = DefaultMaxRecords
	}
	if l.MaxExportBytes == 0 {
		l.MaxExportBytes = DefaultMaxExportBytes
	}
	if l.MaxImportBytes == 0 {
		l.MaxImportBytes = DefaultMaxImportBytes
	}
	if l.MaxRecords < 1 || l.MaxRecords > absoluteMaxRecords || l.MaxExportBytes < 1 || l.MaxImportBytes < 1 {
		return Limits{}, fmt.Errorf("%w: limits", ErrInvalid)
	}
	return l, nil
}

// SetLimits replaces the repository limits. It does not retroactively reject
// an already accepted snapshot; the next mutation and read enforce them.
func (r *Repository) SetLimits(l Limits) error {
	normalized, err := l.normalized()
	if err != nil {
		return err
	}
	r.limitsMu.Lock()
	r.limits = normalized
	r.limitsMu.Unlock()
	return nil
}

func (r *Repository) currentLimits() Limits {
	if r == nil {
		return defaultLimits()
	}
	r.limitsMu.RLock()
	defer r.limitsMu.RUnlock()
	return r.limits
}

func (r *Repository) maxRecords() int {
	if l := r.currentLimits(); l.MaxRecords != 0 {
		return l.MaxRecords
	}
	return DefaultMaxRecords
}

func (r *Repository) maxImportBytes() int {
	if l := r.currentLimits(); l.MaxImportBytes != 0 {
		return l.MaxImportBytes
	}
	return DefaultMaxImportBytes
}

func (r *Repository) maxExportBytes() int {
	if l := r.currentLimits(); l.MaxExportBytes != 0 {
		return l.MaxExportBytes
	}
	return DefaultMaxExportBytes
}
