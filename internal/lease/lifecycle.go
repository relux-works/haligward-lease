package lease

import (
	"math"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/relux-works/haligward-lease/internal/sqlite"
)

type EvictionDeliveryRecord struct {
	ID            int64   `json:"id"`
	LeaseID       string  `json:"lease_id"`
	RequestID     string  `json:"request_id"`
	Trigger       string  `json:"trigger"`
	Channel       string  `json:"channel"`
	Target        string  `json:"target"`
	Status        string  `json:"status"`
	Attempts      int64   `json:"attempts"`
	LastErrorCode *string `json:"last_error_code"`
	CreatedAt     string  `json:"created_at"`
	UpdatedAt     string  `json:"updated_at"`
}

func (s *Store) Renew(leaseID string, durationNS int64, requesterID *string) (string, map[string]any, string) {
	if durationNS <= 0 || requesterID != nil && !ValidRequesterID(*requesterID) {
		return "error", emptyData(), "invalid_request"
	}
	var state, code string
	var data map[string]any
	var events []TerminalEvent
	err := s.withClockTransaction(func(tx *sqlite.Tx, sample Sample) error {
		if err := s.scheduleTx(tx, sample, "scheduler", &events); err != nil {
			return err
		}
		lease, err := leaseByID(tx, leaseID)
		if err != nil {
			rows, queryErr := tx.Query("SELECT id FROM leases WHERE id=?", leaseID)
			if queryErr != nil {
				return queryErr
			}
			if len(rows) == 0 {
				state, code = "error", "unknown_lease"
				return nil
			}
			return err
		}
		data, err = requestResult(tx, lease.RequestID)
		if err != nil {
			return err
		}
		if lease.State != "active" {
			state, code = "error", map[string]string{"expired": "lease_expired", "released": "lease_released", "evicted": "lease_evicted"}[lease.State]
			return nil
		}
		poolRows, err := tx.Query("SELECT class FROM pools WHERE tag=?", lease.Tag)
		if err != nil || len(poolRows) != 1 {
			return sqlite.ErrStorage
		}
		policy, err := effectivePoolPolicy(tx, lease.Tag, nullableString(poolRows[0], "class"))
		if err != nil {
			return err
		}
		if durationNS > policy.maxLeaseNS || sample.MonotonicNS < 0 || durationNS > math.MaxInt64-sample.MonotonicNS {
			state, code = "error", "duration_exceeds_max"
			return nil
		}
		candidate := sample.MonotonicNS + durationNS
		currentRows, err := tx.Query("SELECT granted_monotonic_ns,hard_end_monotonic_ns FROM leases WHERE id=? AND state='active'", leaseID)
		if err != nil || len(currentRows) != 1 {
			return sqlite.ErrStorage
		}
		grantedMono := rowInt(currentRows[0], "granted_monotonic_ns")
		currentHardEnd := rowInt(currentRows[0], "hard_end_monotonic_ns")
		newHardEnd := currentHardEnd
		if candidate > newHardEnd {
			newHardEnd = candidate
		}
		if grantedMono < 0 || newHardEnd < grantedMono || newHardEnd-grantedMono > policy.maxTotalLeaseNS {
			state, code = "error", "duration_exceeds_max"
			return nil
		}
		newDuration := newHardEnd - grantedMono
		newHardEndAt := timestamp(sample.Wall.Add(time.Duration(newHardEnd - sample.MonotonicNS)))
		if _, err := tx.Exec("UPDATE leases SET duration_ns=?,hard_end_at=?,hard_end_monotonic_ns=? WHERE id=? AND state='active'", newDuration, newHardEndAt, newHardEnd, leaseID); err != nil {
			return err
		}
		if requesterID != nil {
			_, holder, legacy, _, err := auditIdentity(tx, &lease.RequestID)
			if err != nil {
				return err
			}
			if legacy == 1 {
				holder = nil
			}
			if err := insertAuditRow(tx, sample, "lease.renew", "caller", nil, nil, nil, nil, nil, &lease.RequestID, *requesterID, holder, 0, &lease.ID, "ok", stringPtr("active"), stringPtr("active")); err != nil {
				return err
			}
		} else if err := insertAudit(tx, sample, "lease.renew", &lease.RequestID, &lease.ID, "ok", stringPtr("active"), stringPtr("active")); err != nil {
			return err
		}
		data, err = requestResult(tx, lease.RequestID)
		if err != nil {
			return err
		}
		state = "renewed"
		return nil
	})
	if err != nil {
		return "error", emptyData(), storageCode(err)
	}
	s.publishEvents(events)
	s.signalChanged()
	return state, data, code
}

func (s *Store) Evict(leaseID, requesterID, reason string) (string, map[string]any, string) {
	if !ValidRequesterID(requesterID) || reason != "" && !validPrintableReason(reason) {
		return "error", emptyData(), "invalid_request"
	}
	var state, code string
	var data map[string]any
	var events []TerminalEvent
	err := s.withClockTransaction(func(tx *sqlite.Tx, sample Sample) error {
		if err := s.scheduleTx(tx, sample, "scheduler", &events); err != nil {
			return err
		}
		rows, err := tx.Query("SELECT id FROM leases WHERE id=?", leaseID)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			state, code = "error", "unknown_lease"
			return nil
		}
		lease, err := leaseByID(tx, leaseID)
		if err != nil {
			return err
		}
		if lease.State == "active" {
			resource, err := loadResource(tx, lease.ResourceID)
			if err != nil {
				return err
			}
			if err := endLease(tx, sample, lease, resource, "evicted", "lease.evict", "eviction"); err != nil {
				return err
			}
			if err := insertAuditForCaller(tx, sample, "lease.evict", requesterID, &lease.ID, "ok", stringPtr("active"), stringPtr("evicted")); err != nil {
				return err
			}
			if err := enqueueEvictionDeliveries(tx, sample, lease, "eviction", ""); err != nil {
				return err
			}
			state = "evicted"
		} else {
			state = lease.State
		}
		data, err = requestResult(tx, lease.RequestID)
		if err != nil {
			return err
		}
		return s.scheduleQueued(tx, sample, &events)
	})
	if err != nil {
		return "error", emptyData(), storageCode(err)
	}
	s.publishEvents(events)
	s.signalChanged()
	return state, data, code
}

func validPrintableReason(value string) bool {
	if len(value) < 1 || len(value) > 128 || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

func (s *Store) EvictionList(leaseID string, limit int64) (map[string]any, string) {
	if limit < 1 || limit > 100 {
		return emptyData(), "invalid_request"
	}
	query := "SELECT id,lease_id,request_id,trigger,channel,target,status,attempts,last_error_code,created_at,updated_at FROM eviction_deliveries"
	var args []any
	if leaseID != "" {
		query += " WHERE lease_id=?"
		args = append(args, leaseID)
	}
	query += " ORDER BY id DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return emptyData(), storageCode(err)
	}
	items := make([]EvictionDeliveryRecord, 0, len(rows))
	for _, row := range rows {
		items = append(items, EvictionDeliveryRecord{ID: rowInt(row, "id"), LeaseID: rowString(row, "lease_id"), RequestID: rowString(row, "request_id"), Trigger: rowString(row, "trigger"), Channel: rowString(row, "channel"), Target: rowString(row, "target"), Status: rowString(row, "status"), Attempts: rowInt(row, "attempts"), LastErrorCode: nullableString(row, "last_error_code"), CreatedAt: rowString(row, "created_at"), UpdatedAt: rowString(row, "updated_at")})
	}
	return map[string]any{"deliveries": items}, ""
}

func enqueueEvictionDeliveries(tx *sqlite.Tx, sample Sample, item LeaseRecord, trigger, evictedBy string) error {
	rows, err := tx.Query(`SELECT r.tag,h.webhook_url,h.sanctuary_holder,h.sanctuary_supervisor,h.callback_name,
p.default_webhook_url,p.default_sanctuary_supervisor,p.default_callback_name
FROM requests r JOIN pools pl ON pl.tag=r.tag
LEFT JOIN lease_hooks h ON h.request_id=r.request_id
LEFT JOIN pool_policies p ON p.tag=r.tag WHERE r.request_id=?`, item.RequestID)
	if err != nil || len(rows) != 1 {
		return sqlite.ErrStorage
	}
	row := rows[0]
	type delivery struct{ channel, target string }
	selected := []delivery{}
	choose := func(primary, fallback *string) *string {
		if primary != nil {
			return primary
		}
		return fallback
	}
	if target := choose(nullableString(row, "webhook_url"), nullableString(row, "default_webhook_url")); target != nil && *target != "" {
		selected = append(selected, delivery{"webhook", *target})
	}
	if target := nullableString(row, "sanctuary_holder"); target != nil && *target != "" {
		selected = append(selected, delivery{"sanctuary_holder", *target})
	}
	if target := choose(nullableString(row, "sanctuary_supervisor"), nullableString(row, "default_sanctuary_supervisor")); target != nil && *target != "" {
		selected = append(selected, delivery{"sanctuary_supervisor", *target})
	}
	if target := choose(nullableString(row, "callback_name"), nullableString(row, "default_callback_name")); target != nil && *target != "" {
		selected = append(selected, delivery{"callback", *target})
	}
	at := timestamp(sample.Wall)
	for _, job := range selected {
		if _, err := tx.Exec(`INSERT INTO eviction_deliveries(lease_id,request_id,trigger,channel,target,status,attempts,last_error_code,created_at,updated_at) VALUES(?,?,?,?,?,'pending',0,NULL,?,?)`, item.ID, item.RequestID, trigger, job.channel, job.target, at, at); err != nil {
			return err
		}
	}
	_ = evictedBy
	return nil
}
