package lease

import (
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"github.com/relux-works/haligward-lease/internal/sqlite"
)

type poolPolicy struct {
	maxLeaseNS          int64
	maxTotalLeaseNS     int64
	maxWaitNS           int64
	priority            int64
	maxActive           *int64
	webhookURL          *string
	sanctuarySupervisor *string
	callbackName        *string
}

// effectivePoolPolicy resolves per-pool overrides over class and global defaults.
func effectivePoolPolicy(tx *sqlite.Tx, tag string, class *string) (poolPolicy, error) {
	policy := poolPolicy{maxLeaseNS: maxLeaseNS, maxTotalLeaseNS: 4 * maxLeaseNS, maxWaitNS: maxWaitNS}
	if class != nil {
		classPolicy, err := loadLeaseClassPolicy(tx, *class)
		if err != nil {
			return poolPolicy{}, err
		}
		policy.maxLeaseNS = classPolicy.maxLeaseNS
		policy.maxTotalLeaseNS = 4 * classPolicy.maxLeaseNS
		policy.priority = classPolicy.priority
		policy.maxActive = int64Ptr(classPolicy.maxActive)
	}
	rows, err := tx.Query(`SELECT max_lease_ns,max_total_lease_ns,max_wait_ns,priority,max_active,default_webhook_url,default_sanctuary_supervisor,default_callback_name FROM pool_policies WHERE tag=?`, tag)
	if err != nil {
		return poolPolicy{}, err
	}
	if len(rows) == 0 {
		return policy, nil
	}
	if len(rows) != 1 {
		return poolPolicy{}, sqlite.ErrStorage
	}
	row := rows[0]
	policy.maxLeaseNS = rowInt(row, "max_lease_ns")
	policy.maxTotalLeaseNS = rowInt(row, "max_total_lease_ns")
	policy.maxWaitNS = rowInt(row, "max_wait_ns")
	policy.priority = rowInt(row, "priority")
	policy.maxActive = nullableInt(row, "max_active")
	policy.webhookURL = nullableString(row, "default_webhook_url")
	policy.sanctuarySupervisor = nullableString(row, "default_sanctuary_supervisor")
	policy.callbackName = nullableString(row, "default_callback_name")
	if policy.maxLeaseNS <= 0 || policy.maxTotalLeaseNS < policy.maxLeaseNS || policy.maxWaitNS <= 0 || policy.priority < 0 || policy.maxActive != nil && *policy.maxActive < 1 {
		return poolPolicy{}, sqlite.ErrStorage
	}
	return policy, nil
}

func (p poolPolicy) record(tag, updatedBy, updatedAt string) PoolPolicyRecord {
	return PoolPolicyRecord{Tag: tag, MaxLeaseNS: p.maxLeaseNS, MaxTotalLeaseNS: p.maxTotalLeaseNS, MaxWaitNS: p.maxWaitNS, Priority: p.priority, MaxActive: p.maxActive, DefaultWebhookURL: p.webhookURL, DefaultSanctuarySupervisor: p.sanctuarySupervisor, DefaultCallbackName: p.callbackName, UpdatedBy: updatedBy, UpdatedAt: updatedAt}
}

type PoolPolicyInput struct {
	RequesterID                string
	Tag                        string
	MaxLeaseNS                 *int64
	MaxTotalLeaseNS            *int64
	MaxWaitNS                  *int64
	Priority                   *int64
	MaxActive                  **int64
	DefaultWebhookURL          *string
	DefaultSanctuarySupervisor *string
	DefaultCallbackName        *string
}

func (s *Store) ConfigurePool(in PoolPolicyInput) (string, map[string]any, string) {
	if !ValidRequesterID(in.RequesterID) || !tagIDPattern.MatchString(in.Tag) {
		return "error", emptyData(), "invalid_request"
	}
	var state, code string
	var data map[string]any
	var events []TerminalEvent
	err := s.withClockTransaction(func(tx *sqlite.Tx, sample Sample) error {
		if err := s.scheduleTx(tx, sample, "scheduler", &events); err != nil {
			return err
		}
		pools, err := tx.Query("SELECT class FROM pools WHERE tag=?", in.Tag)
		if err != nil {
			return err
		}
		if len(pools) == 0 {
			state, code = "error", "unknown_tag"
			return nil
		}
		class := nullableString(pools[0], "class")
		policy, err := effectivePoolPolicy(tx, in.Tag, class)
		if err != nil {
			return err
		}
		if in.MaxLeaseNS != nil {
			policy.maxLeaseNS = *in.MaxLeaseNS
		}
		if in.MaxTotalLeaseNS != nil {
			policy.maxTotalLeaseNS = *in.MaxTotalLeaseNS
		}
		if in.MaxWaitNS != nil {
			policy.maxWaitNS = *in.MaxWaitNS
		}
		if in.Priority != nil {
			policy.priority = *in.Priority
		}
		if in.MaxActive != nil {
			policy.maxActive = *in.MaxActive
		}
		if in.DefaultWebhookURL != nil {
			if *in.DefaultWebhookURL == "" {
				policy.webhookURL = nil
			} else {
				policy.webhookURL = in.DefaultWebhookURL
			}
		}
		if in.DefaultSanctuarySupervisor != nil {
			if *in.DefaultSanctuarySupervisor == "" {
				policy.sanctuarySupervisor = nil
			} else {
				policy.sanctuarySupervisor = in.DefaultSanctuarySupervisor
			}
		}
		if in.DefaultCallbackName != nil {
			if *in.DefaultCallbackName == "" {
				policy.callbackName = nil
			} else {
				policy.callbackName = in.DefaultCallbackName
			}
		}
		if in.MaxTotalLeaseNS == nil && policy.maxTotalLeaseNS < policy.maxLeaseNS {
			policy.maxTotalLeaseNS = policy.maxLeaseNS
		}
		if policy.maxLeaseNS <= 0 || policy.maxTotalLeaseNS < policy.maxLeaseNS || policy.maxWaitNS <= 0 || policy.priority < 0 || policy.maxActive != nil && *policy.maxActive < 1 {
			state, code = "error", "invalid_request"
			return nil
		}
		at := timestamp(sample.Wall)
		var maxActive any
		if policy.maxActive != nil {
			maxActive = *policy.maxActive
		}
		if _, err := tx.Exec(`INSERT INTO pool_policies(tag,max_lease_ns,max_total_lease_ns,max_wait_ns,priority,max_active,default_webhook_url,default_sanctuary_supervisor,default_callback_name,updated_by,updated_at)
VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(tag) DO UPDATE SET max_lease_ns=excluded.max_lease_ns,max_total_lease_ns=excluded.max_total_lease_ns,max_wait_ns=excluded.max_wait_ns,priority=excluded.priority,max_active=excluded.max_active,default_webhook_url=excluded.default_webhook_url,default_sanctuary_supervisor=excluded.default_sanctuary_supervisor,default_callback_name=excluded.default_callback_name,updated_by=excluded.updated_by,updated_at=excluded.updated_at`, in.Tag, policy.maxLeaseNS, policy.maxTotalLeaseNS, policy.maxWaitNS, policy.priority, maxActive, nullableSQLString(policy.webhookURL), nullableSQLString(policy.sanctuarySupervisor), nullableSQLString(policy.callbackName), in.RequesterID, at); err != nil {
			return err
		}
		if err := insertAuditForCaller(tx, sample, "pool.configure", in.RequesterID, &in.Tag, "ok", nil, stringPtr("configured")); err != nil {
			return err
		}
		policy, err = effectivePoolPolicy(tx, in.Tag, class)
		if err != nil {
			return err
		}
		data = map[string]any{"policy": policy.record(in.Tag, in.RequesterID, at)}
		state = "configured"
		return s.scheduleQueued(tx, sample, &events)
	})
	if err != nil {
		return "error", emptyData(), storageCode(err)
	}
	s.publishEvents(events)
	s.signalChanged()
	return state, data, code
}

func int64Ptr(value int64) *int64 { return &value }

func validWebhookURL(value string) bool {
	if len(value) == 0 || len(value) > 512 || strings.ContainsAny(value, "\x00\r\n") {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	parsed, err := url.ParseRequestURI(value)
	return err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != ""
}

func validHookNameOrClear(value string) bool {
	return value == "" || len(value) <= 64 && hookNamePattern.MatchString(value)
}

var hookNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
