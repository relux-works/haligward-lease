package lease

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/relux-works/haligward-lease/internal/sqlite"
)

type SanctuaryNotifier interface {
	Notify(ctx context.Context, executionID, noticeID, ref, prompt string) error
}

type EvictionNotice struct {
	Event              string  `json:"event"`
	Trigger            string  `json:"trigger"`
	LeaseID            string  `json:"lease_id"`
	RequestID          string  `json:"request_id"`
	Tag                string  `json:"tag"`
	ResourceID         string  `json:"resource_id"`
	HolderID           *string `json:"holder_id"`
	FencingToken       int64   `json:"fencing_token"`
	EvictedBy          string  `json:"evicted_by,omitempty"`
	EndedAt            string  `json:"ended_at"`
	EndedResourceState string  `json:"ended_resource_state"`
}

type evictionJob struct{ id int64 }

func (s *Server) startEvictionDispatcher() {
	s.hookCtx, s.hookCancel = context.WithCancel(context.Background())
	s.hookSemaphore = make(chan struct{}, 8)
	s.hookDispatching = make(map[int64]bool)
}

func (s *Server) stopEvictionDispatcher() {
	s.hookMu.Lock()
	s.hookClosing = true
	if s.hookCancel != nil {
		s.hookCancel()
	}
	s.hookMu.Unlock()
	s.hookWG.Wait()
}

func (s *Server) dispatchPendingEvictions() {
	rows, err := s.store.db.Query("SELECT id FROM eviction_deliveries WHERE status='pending' ORDER BY id")
	if err != nil {
		return
	}
	for _, row := range rows {
		id := rowInt(row, "id")
		s.hookMu.Lock()
		if s.hookClosing || s.hookDispatching[id] {
			s.hookMu.Unlock()
			continue
		}
		s.hookDispatching[id] = true
		s.hookWG.Add(1)
		s.hookMu.Unlock()
		go func(job evictionJob) {
			defer s.hookWG.Done()
			defer func() { s.hookMu.Lock(); delete(s.hookDispatching, job.id); s.hookMu.Unlock() }()
			select {
			case s.hookSemaphore <- struct{}{}:
			case <-s.hookCtx.Done():
				return
			}
			defer func() { <-s.hookSemaphore }()
			s.deliverEviction(job)
		}(evictionJob{id: id})
	}
}

func (s *Server) deliverEviction(job evictionJob) {
	rows, err := s.store.db.Query(`SELECT d.id,d.lease_id,d.request_id,d.trigger,d.channel,d.target,l.holder_id,l.resource_id,l.fencing_token,l.ended_at,l.ended_resource_state,r.tag
FROM eviction_deliveries d JOIN leases l ON l.id=d.lease_id JOIN resources r ON r.id=l.resource_id WHERE d.id=? AND d.status='pending'`, job.id)
	if err != nil || len(rows) != 1 {
		return
	}
	row := rows[0]
	trigger := rowString(row, "trigger")
	event := "lease.expired"
	if trigger == "eviction" {
		event = "lease.evicted"
	}
	notice := EvictionNotice{Event: event, Trigger: trigger, LeaseID: rowString(row, "lease_id"), RequestID: rowString(row, "request_id"), Tag: rowString(row, "tag"), ResourceID: rowString(row, "resource_id"), HolderID: nullableString(row, "holder_id"), FencingToken: rowInt(row, "fencing_token"), EndedAt: rowString(row, "ended_at"), EndedResourceState: rowString(row, "ended_resource_state")}
	if trigger == "eviction" {
		by, err := s.store.db.Query("SELECT requester_id FROM audit WHERE operation='lease.evict' AND actor_kind='caller' AND target_id=? ORDER BY sequence DESC LIMIT 1", notice.LeaseID)
		if err == nil && len(by) > 0 {
			notice.EvictedBy = rowString(by[0], "requester_id")
		}
	}
	payload, err := json.Marshal(notice)
	if err != nil {
		return
	}
	channel, target := rowString(row, "channel"), rowString(row, "target")
	status, attempts, lastCode := s.deliverEvictionTarget(channel, target, notice, payload)
	updatedAt := timestamp(time.Now().UTC())
	if sample, sampleErr := readClockSample(s.clock); sampleErr == nil {
		updatedAt = timestamp(sample.Wall)
	}
	_ = s.store.db.Transaction(func(tx *sqlite.Tx) error {
		_, err := tx.Exec("UPDATE eviction_deliveries SET status=?,attempts=?,last_error_code=?,updated_at=? WHERE id=? AND status='pending'", status, attempts, nullableSQLString(lastCode), updatedAt, job.id)
		return err
	})
}

func (s *Server) deliverEvictionTarget(channel, target string, notice EvictionNotice, payload []byte) (string, int64, *string) {
	timeout := s.config.HookTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	switch channel {
	case "webhook":
		client := s.config.HTTPClient
		if client == nil {
			client = &http.Client{}
		}
		var last string
		for attempt := int64(1); attempt <= 2; attempt++ {
			ctx, cancel := context.WithTimeout(s.hookCtx, timeout)
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(payload))
			if err == nil {
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("X-Haligward-Lease-Event", notice.Event)
				req.Header.Set("X-Archon-Lease-Event", notice.Event)
				if len(s.config.WebhookSecret) > 0 {
					mac := hmac.New(sha256.New, s.config.WebhookSecret)
					_, _ = mac.Write(payload)
					signature := "sha256=" + hex.EncodeToString(mac.Sum(nil))
					req.Header.Set("X-Haligward-Lease-Signature", signature)
					req.Header.Set("X-Archon-Lease-Signature", signature)
				}
			}
			var resp *http.Response
			if err == nil {
				resp, err = client.Do(req)
			}
			if err == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
				if resp.StatusCode >= 200 && resp.StatusCode < 300 {
					cancel()
					return "delivered", attempt, nil
				}
				last = "http_status"
				retry := resp.StatusCode >= 500
				cancel()
				if !retry {
					return "failed", attempt, stringPtr(last)
				}
				continue
			}
			last = "connect_failed"
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				last = "timeout"
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				last = "timeout"
			}
			cancel()
			if last == "timeout" || attempt == 2 {
				return "failed", attempt, stringPtr(last)
			}
		}
		return "failed", 2, stringPtr(last)
	case "sanctuary_holder", "sanctuary_supervisor":
		ctx, cancel := context.WithTimeout(s.hookCtx, timeout)
		defer cancel()
		if s.config.SanctuaryNotifier != nil {
			err := s.config.SanctuaryNotifier.Notify(ctx, target, notice.LeaseID+"-"+channel, notice.LeaseID, string(payload))
			if err == nil {
				return "delivered", 1, nil
			}
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return "failed", 1, stringPtr("timeout")
			}
			return "failed", 1, stringPtr("exec_failed")
		}
		binary := s.config.SanctuaryBin
		if binary == "" {
			binary, _ = exec.LookPath("haligward-sanctuary")
			if binary == "" {
				binary, _ = exec.LookPath("archon-sanctuary")
			}
			if binary == "" {
				return "failed", 1, stringPtr("unconfigured")
			}
		}
		if !filepath.IsAbs(binary) {
			found, err := exec.LookPath(binary)
			if err != nil {
				return "failed", 1, stringPtr("unconfigured")
			}
			binary = found
		}
		cmd := exec.CommandContext(ctx, binary, "enqueue", "--execution", target, "--id", notice.LeaseID+"-"+channel, "--ref", notice.LeaseID, "--prompt", string(payload))
		if err := cmd.Run(); err != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return "failed", 1, stringPtr("timeout")
			}
			return "failed", 1, stringPtr("exec_failed")
		}
		return "delivered", 1, nil
	case "callback":
		argv, ok := s.config.Callbacks[target]
		if !ok || len(argv) == 0 || !filepath.IsAbs(argv[0]) {
			return "failed", 1, stringPtr("unconfigured")
		}
		ctx, cancel := context.WithTimeout(s.hookCtx, timeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
		cmd.Stdin = bytes.NewReader(payload)
		if err := cmd.Run(); err != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return "failed", 1, stringPtr("timeout")
			}
			return "failed", 1, stringPtr("exec_failed")
		}
		return "delivered", 1, nil
	default:
		return "failed", 1, stringPtr("unconfigured")
	}
}

func validateCallbacks(callbacks map[string][]string) error {
	for name, argv := range callbacks {
		if !validHookNameOrClear(name) || name == "" || len(argv) == 0 || !filepath.IsAbs(argv[0]) {
			return errInvalidRequest
		}
		for _, arg := range argv {
			if strings.ContainsRune(arg, 0) {
				return errInvalidRequest
			}
		}
	}
	return nil
}
