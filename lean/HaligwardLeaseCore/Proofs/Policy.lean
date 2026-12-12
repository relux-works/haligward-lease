import HaligwardLeaseCore.Proofs.SpecModel

open Aeneas Aeneas.Std Result haligward_lease_core types core.result.Result

namespace HaligwardLeaseCore.Proofs.Policy

open Common SpecModel

open policy

theorem pool_policy_bounds_sound (p : PoolPolicyBounds) :
    policy.validate_pool_policy p = ok (Ok ()) ↔
      1 ≤ p.max_lease_ns.val ∧ p.max_lease_ns.val ≤ p.max_total_lease_ns.val ∧
      1 ≤ p.max_wait_ns.val ∧ 0 ≤ p.priority.val ∧
      (p.has_max_active = true → 1 ≤ p.max_active.val) := by
  simp [validate_pool_policy, check_policy_max_lease, check_policy_max_total,
    check_policy_max_wait, check_policy_priority, check_policy_max_active,
    NonNegativeI64.parse, PositiveI64.parse, parse_max_active_cap]
  repeat' (split <;> try simp only [bind_ok, try_branch_ok, try_branch_err, from_residual_err])
  all_goals simp_all

theorem acquire_wait_strict_bounds_sound (d l : Std.I64) (m : WaitMode)
    (has : Bool) (t w : Std.I64) :
    (policy.check_acquire_duration d l = ok (Ok ()) ↔ 0 < d.val ∧ d.val ≤ l.val) ∧
    (policy.check_acquire_duration d l = ok (Err .InvalidDuration) ↔ d.val ≤ 0) ∧
    (policy.check_acquire_duration d l = ok (Err .DurationExceedsMax) ↔
      0 < d.val ∧ l.val < d.val) ∧
    (policy.check_acquire_wait_strict m has t w = ok (Ok ()) ↔
      (m = .NoWait ∧ has = false ∧ t.val = 0) ∨
      (m = .Wait ∧ has = true ∧ 1 ≤ t.val ∧ t.val ≤ w.val)) ∧
    (policy.check_acquire_wait_strict m has t w = ok (Err .InvalidWaitTimeout) ↔
      (m = .NoWait ∧ (has = true ∨ t.val ≠ 0)) ∨
      (m = .Wait ∧ (has = false ∨ t.val < 1))) ∧
    (policy.check_acquire_wait_strict m has t w = ok (Err .WaitExceedsMax) ↔
      m = .Wait ∧ has = true ∧ 1 ≤ t.val ∧ w.val < t.val) := by
  rw [duration_refines, wait_refines]
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  all_goals first
    | unfold durationCheck; split_ifs <;> simp_all
    | cases m <;> cases has <;> simp [waitCheck, bne_iff_ne] <;> split_ifs <;> simp_all

private theorem waiter_outranks_iff (pa sa pb sb : Std.I64) :
    policy.waiter_outranks pa sa pb sb = ok true ↔
      (pa.val > pb.val ∨ (pa.val = pb.val ∧ sa.val < sb.val)) := by
  unfold policy.waiter_outranks
  by_cases hpeq : pa = pb
  · subst hpeq
    simp only [bne_self_eq_false, Bool.false_eq_true, ↓reduceIte, Result.ok.injEq,
      decide_eq_true_eq, true_and]
    constructor
    · intro hlt; exact Or.inr hlt
    · intro h
      rcases h with hgt | hlt
      · omega
      · exact hlt
  · have hne_val : pa.val ≠ pb.val := fun hv => hpeq (IScalar.eq_of_val_eq hv)
    have hbne : (pa != pb) = true := by
      simp [bne_iff_ne, hpeq]
    simp only [hbne, ↓reduceIte, Result.ok.injEq, decide_eq_true_eq]
    constructor
    · intro hgt; exact Or.inl hgt
    · intro h
      rcases h with hgt | ⟨heq, _⟩
      · exact hgt
      · exact absurd heq hne_val

private theorem waiter_outranks_eq_false_of_not_true (pa sa pb sb : Std.I64)
    (h : policy.waiter_outranks pa sa pb sb ≠ ok true) :
    policy.waiter_outranks pa sa pb sb = ok false := by
  unfold policy.waiter_outranks at h ⊢
  split at h <;> split <;> rename_i h1 h2
  · cases hb : decide (pa > pb)
    · rfl
    · rw [hb] at h; exact absurd rfl h
  · exact absurd h1 h2
  · exact absurd h2 h1
  · cases hb : decide (sa < sb)
    · rfl
    · rw [hb] at h; exact absurd rfl h

/-- `waiter_outranks` is a strict total order (irreflexive, asymmetric, transitive)
    ordering waiters by priority descending and FIFO queue sequence ascending (`SPEC-001 HL-CORE-004`). -/
theorem waiter_outranks_strict_order (pa sa pb sb pc sc : Std.I64) :
    policy.waiter_outranks pa sa pa sa = ok false ∧
    (policy.waiter_outranks pa sa pb sb = ok true →
      policy.waiter_outranks pb sb pa sa = ok false) ∧
    (policy.waiter_outranks pa sa pb sb = ok true →
      policy.waiter_outranks pb sb pc sc = ok true →
      policy.waiter_outranks pa sa pc sc = ok true) ∧
    (pa.val > pb.val → policy.waiter_outranks pa sa pb sb = ok true) ∧
    (pa = pb → sa.val < sb.val → policy.waiter_outranks pa sa pb sb = ok true) ∧
    (policy.waiter_outranks pa sa pb sb = ok true ↔
      pa.val > pb.val ∨ (pa.val = pb.val ∧ sa.val < sb.val)) ∧
    (pa ≠ pb ∨ sa ≠ sb → policy.waiter_outranks pa sa pb sb = ok true ∨
      policy.waiter_outranks pb sb pa sa = ok true) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, waiter_outranks_iff .., ?_⟩
  · apply waiter_outranks_eq_false_of_not_true
    intro htrue
    rw [waiter_outranks_iff] at htrue
    omega
  · intro hab
    rw [waiter_outranks_iff] at hab
    apply waiter_outranks_eq_false_of_not_true
    intro htrue
    rw [waiter_outranks_iff] at htrue
    omega
  · intro hab hbc
    rw [waiter_outranks_iff] at hab hbc ⊢
    omega
  · intro hgt
    rw [waiter_outranks_iff]
    exact Or.inl hgt
  · intro hpeq hlt
    subst hpeq
    rw [waiter_outranks_iff]
    exact Or.inr ⟨rfl, hlt⟩
  · simp only [waiter_outranks_iff, ne_eq, i64_eq]
    omega

def ready (x : AcquirePolicyInput) : Prop :=
  durationCheck x.duration_ns x.effective_max_lease_ns = Ok () ∧
  waitCheck x.wait_mode (supplied x.wait_mode) x.wait_timeout_ns x.effective_max_wait_ns = Ok () ∧
  x.tag_exists = true ∧ x.pool_mode = .Manual ∧ x.all_resources_disabled = false

private theorem admitted_result (x : AcquirePolicyInput) (v : AcquireVerdict) :
    evaluate_acquire_policy x = ok (Ok v) ↔ ready x ∧ dispatch x = Ok v := by
  rw [evaluate_acquire_policy_refines_spec]
  unfold evalAcquire ready
  cases durationCheck x.duration_ns x.effective_max_lease_ns <;>
    cases waitCheck x.wait_mode (supplied x.wait_mode) x.wait_timeout_ns x.effective_max_wait_ns <;>
    simp [after]
  cases x.tag_exists <;> cases x.pool_mode <;> cases x.all_resources_disabled <;> simp

theorem queue_sequence_exhaustion_fail_closed (x : AcquirePolicyInput)
    (h : x.tag_next_queue_seq = MAX_INT64 ∨
      (x.has_class = true ∧ x.class_next_queue_seq = MAX_INT64)) :
    policy.check_queue_capacity x.tag_next_queue_seq x.has_class x.class_next_queue_seq =
      ok (Err .QueueSequenceExhausted) ∧
    policy.evaluate_acquire_policy x ≠ ok (Ok .Enqueue) ∧
    (ready x → grantable x = false → x.wait_mode = .Wait →
      policy.evaluate_acquire_policy x = ok (Err .QueueSequenceExhausted)) := by
  have q : queueOpen x.tag_next_queue_seq x.has_class x.class_next_queue_seq = false := by
    rcases h with h | ⟨h, e⟩ <;> simp [queueOpen, usable, *]
  refine ⟨by simp [queue_refines, q], ?_, ?_⟩
  · rw [Ne, admitted_result]
    unfold dispatch
    cases grantable x <;> cases x.wait_mode <;> simp [q]
  · rintro ⟨hd, hw, ht, hm, he⟩ hg hw'
    rw [evaluate_acquire_policy_refines_spec, evalAcquire, hd, hw]
    simp [after, ht, hm, he, dispatch, hg, hw', q]

def fits (n : Std.I64) (cap : MaxActiveCap) : Prop :=
  0 ≤ n.val ∧ ∀ bound, cap = .Bounded bound → n.val < bound.val

private theorem room_iff (n : Std.I64) (cap : MaxActiveCap) : room n cap = true ↔ fits n cap := by
  cases cap <;> simp [fits, room]

private theorem promotion (head a : Bool) (n : Std.I64) (p : MaxActiveCap)
    (c : Std.I64) (l : MaxActiveCap) (higher : Bool) :
    can_promote_class_head head a n p c l higher =
      ok (head && a && room n p && room c l && !higher) := by
  simp only [can_promote_class_head, room_refines, bind_ok]
  cases head <;> cases a <;> cases room n p <;> cases room c l <;> cases higher <;> rfl

/-- Boundary tests use mathematical neighbours. No addition is performed on a saturated counter. -/
def boundary (n bound : Std.I64) : Prop :=
  (n.val = bound.val - 1 → 1 ≤ bound.val →
    can_grant_direct_acquire true n (.Bounded bound) false n .Unlimited false false = ok true ∧
    can_promote_class_head true true n .Unlimited n (.Bounded bound) false = ok true) ∧
  (n.val = bound.val ∨ n.val = bound.val + 1 →
    can_grant_direct_acquire true n (.Bounded bound) false n .Unlimited false false = ok false ∧
    can_promote_class_head true true n .Unlimited n (.Bounded bound) false = ok false)

private theorem near_limit (n bound : Std.I64) : boundary n bound := by
  simp [boundary, direct_refines, direct, promotion, room]
  omega

theorem direct_acquire_and_class_promotion_sound (head a has same higher : Bool)
    (n c : Std.I64) (x : AcquirePolicyInput) :
    (∀ p l : MaxActiveCap,
      (policy.can_grant_direct_acquire a n p has c l same higher = ok true ↔
        a = true ∧ fits n p ∧ (has = true → fits c l) ∧ same = false ∧ higher = false) ∧
      (policy.can_promote_class_head head a n p c l higher = ok true ↔
        head = true ∧ a = true ∧ fits n p ∧ fits c l ∧ higher = false) ∧
      (same = true ∨ higher = true →
        policy.can_grant_direct_acquire a n p has c l same higher = ok false) ∧
      (higher = true → policy.can_promote_class_head head a n p c l higher = ok false)) ∧
    (∀ bound, boundary n bound) ∧
    policy.can_grant_direct_acquire true MAX_INT64 .Unlimited false c .Unlimited false false = ok true ∧
    policy.can_promote_class_head true true MAX_INT64 .Unlimited MAX_INT64
      (.Bounded MAX_INT64) false = ok false ∧
    (policy.evaluate_acquire_policy x = ok (Ok .GrantNow) ↔ ready x ∧
      policy.can_grant_direct_acquire x.has_available_resource x.pool_active_count
        x.pool_max_active x.has_class x.class_active_count x.class_max_active
        x.same_class_waiting x.higher_class_waiting = ok true) := by
  refine ⟨?_, near_limit n, ?_, ?_, ?_⟩
  · intro p l
    rw [direct_refines, promotion]
    refine ⟨?_, ?_, ?_, ?_⟩
    · cases has <;> simp [direct, room_iff, and_assoc]
    · simp [room_iff, and_assoc]
    · rintro (h | h) <;> simp [direct, h]
    · intro h; simp [h]
  · simp [direct_refines, direct, room, max_val]
  · simp [promotion, room]
  · rw [admitted_result, direct_refines]
    unfold dispatch grantable
    split <;> simp_all
    cases x.wait_mode <;> simp
    split <;> simp

/-- Faults are tested independently of their position in the decision order. -/
def fault (x : AcquirePolicyInput) : CoreError → Prop
  | .InvalidDuration => x.duration_ns.val ≤ 0
  | .DurationExceedsMax => x.duration_ns.val > x.effective_max_lease_ns.val
  | .InvalidWaitTimeout => x.wait_mode = .Wait ∧ x.wait_timeout_ns.val < 1
  | .WaitExceedsMax => x.wait_mode = .Wait ∧ x.wait_timeout_ns.val > x.effective_max_wait_ns.val
  | .UnknownTag => x.tag_exists = false
  | .AdapterRequired => x.pool_mode = .Command
  | .PoolDisabled => x.all_resources_disabled = true
  | .NoWaitBusy => x.wait_mode = .NoWait ∧ grantable x = false
  | .QueueSequenceExhausted => x.wait_mode = .Wait ∧ grantable x = false ∧
      queueOpen x.tag_next_queue_seq x.has_class x.class_next_queue_seq = false
  | _ => False

def overlap (first second : CoreError) : Prop :=
  ∃ x, 0 < x.effective_max_lease_ns.val ∧ 0 < x.effective_max_wait_ns.val ∧
    fault x first ∧ fault x second ∧ evaluate_acquire_policy x = ok (Err first)

private def waiting : AcquirePolicyInput :=
  { tag_exists := true, pool_mode := .Manual, duration_ns := 1#i64, wait_mode := .Wait,
    wait_timeout_ns := 1#i64, effective_max_lease_ns := 1#i64, effective_max_wait_ns := 1#i64,
    all_resources_disabled := false, has_available_resource := false, pool_active_count := 0#i64,
    pool_max_active := .Unlimited, class_active_count := 0#i64, class_max_active := .Unlimited,
    same_class_waiting := false, higher_class_waiting := false, tag_next_queue_seq := 1#i64,
    has_class := false, class_next_queue_seq := 1#i64 }

/-- The last two refusals are disjoint branches. Both compete with PoolDisabled. -/
theorem acquire_policy_precedence_and_overlap_witnesses (x : AcquirePolicyInput) :
    policy.evaluate_acquire_policy x =
      ok (after (durationCheck x.duration_ns x.effective_max_lease_ns) <|
        after (waitCheck x.wait_mode (supplied x.wait_mode) x.wait_timeout_ns x.effective_max_wait_ns) <|
        if !x.tag_exists then Err .UnknownTag else
        match x.pool_mode with
        | .Command => Err .AdapterRequired
        | .Manual => if x.all_resources_disabled then Err .PoolDisabled
          else if grantable x then Ok .GrantNow else
            match x.wait_mode with
            | .NoWait => Err .NoWaitBusy
            | .Wait => if queueOpen x.tag_next_queue_seq x.has_class x.class_next_queue_seq
                       then Ok .Enqueue else Err .QueueSequenceExhausted) ∧
    overlap .DurationExceedsMax .WaitExceedsMax ∧
    overlap .WaitExceedsMax .UnknownTag ∧
    overlap .UnknownTag .AdapterRequired ∧
    overlap .AdapterRequired .PoolDisabled ∧
    overlap .PoolDisabled .NoWaitBusy ∧
    overlap .PoolDisabled .QueueSequenceExhausted ∧
    overlap .InvalidDuration .InvalidWaitTimeout ∧
    overlap .DurationExceedsMax .InvalidWaitTimeout ∧
    overlap .InvalidWaitTimeout .UnknownTag ∧
    (0 < x.effective_max_lease_ns.val → ¬ (fault x .InvalidDuration ∧ fault x .DurationExceedsMax)) ∧
    (0 < x.effective_max_wait_ns.val → ¬ (fault x .InvalidWaitTimeout ∧ fault x .WaitExceedsMax)) := by
  refine ⟨evaluate_acquire_policy_refines_spec x,
    ⟨{waiting with duration_ns := 2#i64, wait_timeout_ns := 2#i64}, ?_⟩,
    ⟨{waiting with wait_timeout_ns := 2#i64, tag_exists := false}, ?_⟩,
    ⟨{waiting with tag_exists := false, pool_mode := .Command}, ?_⟩,
    ⟨{waiting with pool_mode := .Command, all_resources_disabled := true}, ?_⟩,
    ⟨{waiting with all_resources_disabled := true, wait_mode := .NoWait, wait_timeout_ns := 0#i64}, ?_⟩,
    ⟨{waiting with all_resources_disabled := true, tag_next_queue_seq := MAX_INT64}, ?_⟩,
    ⟨{waiting with duration_ns := 0#i64, wait_timeout_ns := 0#i64}, ?_⟩,
    ⟨{waiting with duration_ns := 2#i64, wait_timeout_ns := 0#i64}, ?_⟩,
    ⟨{waiting with wait_timeout_ns := 0#i64, tag_exists := false}, ?_⟩,
    by simp only [fault]; omega, by simp only [fault]; omega⟩
  all_goals simp [evaluate_acquire_policy_refines_spec, evalAcquire, after, durationCheck,
    waitCheck, supplied, waiting, fault, grantable, direct, queueOpen, usable]

end HaligwardLeaseCore.Proofs.Policy
