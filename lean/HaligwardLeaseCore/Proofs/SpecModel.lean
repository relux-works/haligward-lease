import HaligwardLeaseCore.Proofs.Common

open Aeneas Aeneas.Std Result haligward_lease_core types core.result.Result

namespace HaligwardLeaseCore.Proofs.SpecModel

open Common

open policy rbac lease_fsm resource

/-! Decisions shared by multiple safety properties. All arithmetic in the model
uses mathematical integers. Only the refinement lemmas run extracted code. -/

def admin : EffectiveRole → Bool
  | .Admin => true
  | _ => false

def consumer : EffectiveRole → Bool
  | .Consumer | .Admin => true
  | _ => false

def granted : EffectiveRole → Bool
  | .None => false
  | _ => true

def missing (g : EffectiveRole) (anyGrant : Bool) : LeaseAction → Bool
  | .RbacGrant | .RbacRevoke | .RbacList | .ResourceAdd | .PoolConfigure
  | .ResourceDisable | .ResourceEnable | .ResourceRecover | .LeaseEvict => admin g
  | .LeaseWait | .LeaseCancel | .LeaseRenew | .LeaseRelease => consumer g
  | .LeaseStatus | .EvictionList => granted g
  | _ => granted g && anyGrant

def found (g s : EffectiveRole) (tag owner : Bool) (action : LeaseAction) : Bool :=
  let localRole := if tag then s else EffectiveRole.None
  match action with
  | .RbacGrant | .RbacRevoke | .RbacList => admin g
  | .ResourceAdd | .ResourceDisable | .ResourceEnable | .ResourceRecover
  | .PoolConfigure | .LeaseEvict => admin localRole
  | .LeaseAcquire | .LeaseWait => consumer localRole
  | .LeaseRenew | .LeaseCancel | .LeaseRelease =>
    admin localRole || (consumer localRole && owner)
  | .ServiceStatus | .AuditList => granted g
  | .EvictionList => granted g || granted localRole
  | .QueueStatus | .LeaseStatus => granted (if tag then s else g)

def evalRbac (x : RbacEvalInput) : Bool :=
  !x.is_guest_or_disabled && x.requester_matches_sub &&
    if x.target_found then found x.global_role x.scoped_role x.has_target_tag x.is_owner x.action
    else missing x.global_role x.has_any_grant_for_action x.action

def permission (b : Bool) : Verdict Unit := if b then Ok () else Err .Forbidden

private theorem missing_refines (g : EffectiveRole) (b : Bool) (a : LeaseAction) :
    check_missing_target_authority g b a = ok (permission (missing g b a)) := by
  cases g <;> cases a <;> first | rfl | cases b <;> rfl

private theorem found_refines (g s : EffectiveRole) (t o : Bool) (a : LeaseAction) :
    check_found_target_authority g s t o a = ok (permission (found g s t o a)) := by
  cases a <;> cases t <;> simp only [check_found_target_authority, Bool.false_eq_true, ↓reduceIte, bind_ok]
  all_goals first
    | rfl
    | cases g <;> rfl
    | cases s <;> rfl
    | cases s <;> cases o <;> rfl
    | cases g <;> cases s <;> rfl

theorem evaluate_rbac_refines_spec (x : RbacEvalInput) :
    rbac.evaluate_rbac x = ok (permission (evalRbac x)) := by
  unfold evaluate_rbac evalRbac check_not_guest_or_disabled check_requester_bound
  simp only [found_refines, missing_refines]
  cases x.is_guest_or_disabled <;> cases x.requester_matches_sub <;> cases x.target_found <;>
    simp [try_branch_ok, try_branch_err, from_residual_err, permission]

def durationCheck (d maxD : Std.I64) : Verdict Unit :=
  if d.val ≤ 0 then Err .InvalidDuration
  else if d.val > maxD.val then Err .DurationExceedsMax else Ok ()

def waitCheck (m : WaitMode) (has : Bool) (t maxW : Std.I64) : Verdict Unit :=
  match m with
  | .NoWait => if has || t.val != 0 then Err .InvalidWaitTimeout else Ok ()
  | .Wait => if !has || t.val < 1 then Err .InvalidWaitTimeout
             else if t.val > maxW.val then Err .WaitExceedsMax else Ok ()

def supplied : WaitMode → Bool
  | .Wait => true
  | .NoWait => false

def room (n : Std.I64) (cap : MaxActiveCap) : Bool :=
  decide (0 ≤ n.val) && match cap with
    | .Unlimited => true
    | .Bounded k => decide (n.val < k.val)

def direct (available : Bool) (n : Std.I64) (cap : MaxActiveCap) (has : Bool)
    (c : Std.I64) (limit : MaxActiveCap) (same higher : Bool) : Bool :=
  available && room n cap && (!has || room c limit) && !same && !higher

def grantable (x : AcquirePolicyInput) : Bool :=
  direct x.has_available_resource x.pool_active_count x.pool_max_active x.has_class
    x.class_active_count x.class_max_active x.same_class_waiting x.higher_class_waiting

def usable (n : Std.I64) : Bool := decide (1 ≤ n.val) && n != MAX_INT64

def queueOpen (n : Std.I64) (has : Bool) (c : Std.I64) : Bool :=
  usable n && (!has || usable c)

def after (check : Verdict Unit) (next : Verdict AcquireVerdict) : Verdict AcquireVerdict :=
  match check with
  | .Ok _ => next
  | .Err e => Err e

def dispatch (x : AcquirePolicyInput) : Verdict AcquireVerdict :=
  if grantable x then Ok .GrantNow else
    match x.wait_mode with
    | .NoWait => Err .NoWaitBusy
    | .Wait => if queueOpen x.tag_next_queue_seq x.has_class x.class_next_queue_seq
               then Ok .Enqueue else Err .QueueSequenceExhausted

def evalAcquire (x : AcquirePolicyInput) : Verdict AcquireVerdict :=
  after (durationCheck x.duration_ns x.effective_max_lease_ns) <|
  after (waitCheck x.wait_mode (supplied x.wait_mode) x.wait_timeout_ns x.effective_max_wait_ns) <|
  if !x.tag_exists then Err .UnknownTag else
    match x.pool_mode with
    | .Command => Err .AdapterRequired
    | .Manual => if x.all_resources_disabled then Err .PoolDisabled else dispatch x

theorem duration_refines (d l : Std.I64) :
    check_acquire_duration d l = ok (durationCheck d l) := by
  simp [check_acquire_duration, durationCheck, apply_ite ok]

theorem wait_refines (m : WaitMode) (h : Bool) (t l : Std.I64) :
    check_acquire_wait_strict m h t l = ok (waitCheck m h t l) := by
  cases m <;> cases h <;>
    simp [check_acquire_wait_strict, parse_wait_spec, PositiveI64.parse, waitCheck,
      bne_iff_ne, try_branch_err, from_residual_err]
  all_goals split <;> simp_all [try_branch_err, from_residual_err, try_branch_ok,
    PositiveI64.value, apply_ite ok]

theorem room_refines (n : Std.I64) (cap : MaxActiveCap) :
    has_capacity n cap = ok (room n cap) := by
  simp [has_capacity, NonNegativeI64.parse, room]
  split <;> cases cap <;> simp_all [NonNegativeI64.value, PositiveI64.value]

theorem direct_refines (a : Bool) (n : Std.I64) (p : MaxActiveCap) (h : Bool)
    (c : Std.I64) (l : MaxActiveCap) (s k : Bool) :
    can_grant_direct_acquire a n p h c l s k = ok (direct a n p h c l s k) := by
  simp only [can_grant_direct_acquire, room_refines, bind_ok, direct]
  cases a <;> cases room n p <;> cases h <;> cases room c l <;> cases s <;> cases k <;> rfl

theorem queue_refines (n : Std.I64) (h : Bool) (c : Std.I64) :
    check_queue_capacity n h c =
      ok (if queueOpen n h c then Ok () else Err .QueueSequenceExhausted) := by
  simp [check_queue_capacity, queueOpen, usable, bne_iff_ne]
  split_ifs <;> simp_all <;> omega

theorem evaluate_acquire_policy_refines_spec (x : AcquirePolicyInput) :
    policy.evaluate_acquire_policy x = ok (evalAcquire x) := by
  have hw : check_acquire_wait x.wait_mode x.wait_timeout_ns x.effective_max_wait_ns =
      ok (waitCheck x.wait_mode (supplied x.wait_mode) x.wait_timeout_ns x.effective_max_wait_ns) := by
    cases x.wait_mode <;> simp [check_acquire_wait, supplied, wait_refines]
  unfold evaluate_acquire_policy evalAcquire
  simp only [duration_refines, hw, bind_ok]
  cases durationCheck x.duration_ns x.effective_max_lease_ns with
  | Err => simp [after, try_branch_err, from_residual_err]
  | Ok =>
    cases waitCheck x.wait_mode (supplied x.wait_mode) x.wait_timeout_ns x.effective_max_wait_ns with
    | Err => simp [after, try_branch_ok, try_branch_err, from_residual_err]
    | Ok =>
      cases x.tag_exists <;> cases x.pool_mode <;> cases x.all_resources_disabled <;>
        simp [after, check_tag_exists, check_pool_mode_admissible, check_pool_not_disabled,
        try_branch_ok, try_branch_err, from_residual_err]
      simp only [direct_refines, queue_refines, bind_ok, dispatch, grantable]
      cases x.wait_mode <;> split_ifs <;> simp_all [try_branch_ok, try_branch_err, from_residual_err]

/-! Simultaneous transitions use one epoch and one clock sample. On the first
active-to-terminal edge the resource must finish cleanup or become reusable.
A failed resource transition rejects the entire update. -/

def due (e : BootEpochMatch) (n d : Std.I64) : Bool :=
  match e with
  | .BootChanged => true
  | .SameBoot => decide (d.val ≤ n.val)

def leaseNext (s : LeaseState) (op : LeaseStepOp) (expired : Bool) : LeaseState :=
  match s with
  | .Active => if expired then .Expired else
      match op with
      | .Release => .Released
      | .Evict => .Evicted
      | .ExpireCheck => .Active
  | _ => s

def requestNext (s : RequestState) (op : RequestStepOp) (expired : Bool) : RequestState :=
  match s, op with
  | .Queued, .Promote => if expired then .TimedOut else .Leased
  | .Queued, .TimeoutCheck => if expired then .TimedOut else .Queued
  | .Queued, .Cancel => if expired then .TimedOut else .Cancelled
  | .Leased, .Release => if expired then .Expired else .Released
  | .Leased, .Expire => if expired then .Expired else .Leased
  | .Leased, .Evict => if expired then .Expired else .Evicted
  | _, _ => s

def reusable (r : ResourceSnapshot) : ResourceSnapshot :=
  { r with state := if r.fencing_token = MAX_INT64 then .Disabled else .Available }

def finish (r : ResourceSnapshot) : Verdict ResourceSnapshot :=
  match r.state with
  | .Leased =>
    if r.fencing_token.val < 1 then Err .InvalidTransition else
    match r.mode with
    | .Command => Ok { r with state := .CleanupPending }
    | .Manual => Ok (reusable r)
  | _ => Err .InvalidTransition

theorem finish_refines (r : ResourceSnapshot) :
    end_resource_lease r = ok (finish r) := by
  unfold end_resource_lease finish
  cases r.state <;> try rfl
  simp [LeaseFencingToken.parse]
  split <;> cases hm : r.mode <;> simp [hm, try_branch_ok, try_branch_err, from_residual_err,
    LeaseFencingToken.value, reusable]
  split <;> rfl

theorem lease_refines (s : LeaseState) (op : LeaseStepOp) (e : BootEpochMatch) (n d : Std.I64) :
    step_lease s op e n d = ok (leaseNext s op (due e n d)) := by
  cases s <;> cases op <;> cases e <;>
    simp [step_lease, evaluate_release, evaluate_evict, is_deadline_or_boot_reached,
      is_deadline_reached, leaseNext, due, apply_ite ok]

theorem request_refines (s : RequestState) (op : RequestStepOp) (e : BootEpochMatch) (n d : Std.I64) :
    step_request s op e n d = ok (requestNext s op (due e n d)) := by
  cases s <;> cases op <;> try rfl
  all_goals cases e <;> simp [step_request, is_deadline_or_boot_reached,
    is_deadline_reached, requestNext, due, apply_ite ok]

def companion : LeaseStepOp → RequestStepOp
  | .ExpireCheck => .Expire
  | .Release => .Release
  | .Evict => .Evict

/-- The lease and request belong to a single generation. A grant creates
a fresh pair while administrative operations retain the prior generation. -/
structure Coupled where
  resource : resource.ResourceSnapshot
  lease_state : LeaseState
  lease_token : Std.I64
  lease_boot : BootEpochMatch
  request_state : RequestState

def paired : LeaseState → RequestState
  | .Active => .Leased
  | .Released => .Released
  | .Expired => .Expired
  | .Evicted => .Evicted

structure CoupledValid (x : Coupled) : Prop where
  linked : x.request_state = paired x.lease_state
  bound : x.lease_token.val ≤ x.resource.fencing_token.val
  owns : x.lease_state = .Active ↔ x.resource.state = .Leased ∧
    x.request_state = .Leased ∧ x.lease_token = x.resource.fencing_token ∧ 1 ≤ x.lease_token.val

def coupledStep (x : Coupled) (op : LeaseStepOp) (n d : Std.I64) : Verdict Coupled :=
  let expired := due x.lease_boot n d
  let l := leaseNext x.lease_state op expired
  let t := requestNext x.request_state (companion op) expired
  let next := {x with lease_state := l, request_state := t}
  match x.lease_state, l with
  | .Active, .Active => Ok next
  | .Active, _ => match finish x.resource with
    | .Ok y => Ok {next with resource := y}
    | .Err err => Err err
  | _, _ => Ok next

def runCoupled (x : Coupled) (op : LeaseStepOp) (n d : Std.I64) : Result (Verdict Coupled) := do
  let l ← lease_fsm.step_lease x.lease_state op x.lease_boot n d
  let t ← lease_fsm.step_request x.request_state (companion op) x.lease_boot n d
  let next := {x with lease_state := l, request_state := t}
  match x.lease_state, l with
  | .Active, .Active => ok (Ok next)
  | .Active, _ =>
    let rr ← resource.end_resource_lease x.resource
    match rr with
    | .Ok y => ok (Ok {next with resource := y})
    | .Err err => ok (Err err)
  | _, _ => ok (Ok next)

theorem coupled_fsm_refines_spec (x : Coupled) (op : LeaseStepOp) (n d : Std.I64) :
    runCoupled x op n d = ok (coupledStep x op n d) := by
  simp only [runCoupled, lease_refines, request_refines, finish_refines, bind_ok, coupledStep]
  generalize leaseNext x.lease_state op (due x.lease_boot n d) = l
  cases x.lease_state <;> cases l <;> cases finish x.resource <;> rfl

theorem terminal_pair (x : Coupled) (valid : CoupledValid x) (terminal : x.lease_state ≠ .Active)
    (op : LeaseStepOp) (req : RequestStepOp) (e : BootEpochMatch) (n d : Std.I64) :
    step_lease x.lease_state op e n d = ok x.lease_state ∧
    step_request x.request_state req e n d = ok x.request_state := by
  rw [lease_refines, request_refines, valid.linked]
  cases hs : x.lease_state <;> simp [hs] at terminal <;> cases req <;> exact ⟨rfl, rfl⟩

theorem end_preserves {x y : Coupled} (valid : CoupledValid x) (op : LeaseStepOp)
    (n d : Std.I64) (h : runCoupled x op n d = ok (Ok y)) :
    CoupledValid y ∧ y.resource.fencing_token = x.resource.fencing_token ∧
      y.lease_token = x.lease_token ∧ y.lease_boot = x.lease_boot := by
  by_cases active : x.lease_state = .Active
  · obtain ⟨leased, linked, token, pos⟩ := valid.owns.mp active
    have done : ∃ r, finish x.resource = Ok r ∧ r.fencing_token = x.resource.fencing_token := by
      rw [token] at pos
      unfold finish
      rw [leased]
      cases x.resource.mode <;> simp [not_lt.mpr pos, reusable]
    obtain ⟨r, hr, same⟩ := done
    rw [coupled_fsm_refines_spec, Result.ok.injEq] at h
    unfold coupledStep at h
    rw [active, linked, hr] at h
    cases op <;> cases hd : due x.lease_boot n d <;>
      simp [hd, leaseNext, requestNext, companion] at h <;> subst y <;>
      refine ⟨⟨rfl, ?_, ?_⟩, ?_, rfl, rfl⟩ <;>
      simp [same, leased, token, show 1 ≤ x.resource.fencing_token.val from token ▸ pos]
  · obtain ⟨hl, hq⟩ := terminal_pair x valid active op (companion op) x.lease_boot n d
    have noop : runCoupled x op n d = ok (Ok x) := by
      simp only [runCoupled, hl, hq, bind_ok]
      cases hs : x.lease_state <;> simp [hs] at active <;> simp [← hs]
    rw [noop, Result.ok.injEq, core.result.Result.Ok.injEq] at h
    subst y
    exact ⟨valid, rfl, rfl, rfl⟩

def fresh (r : ResourceSnapshot) : Coupled :=
  ⟨r, .Active, r.fencing_token, .SameBoot, .Leased⟩

/-- Grant promotes a fresh queued request. EndLease samples the same
epoch and deadline for release, eviction and expiry of the current pair. -/
inductive LinkedStep : Coupled → Coupled → Prop
  | grant {x : Coupled} {r} (n d : Std.I64)
      (promote : step_request .Queued .Promote .SameBoot n d = ok .Leased)
      (granted : grant_resource x.resource = ok (Ok r)) : LinkedStep x (fresh r)
  | endLease {x y} (op : LeaseStepOp) (n d : Std.I64)
      (ended : runCoupled x op n d = ok (Ok y)) : LinkedStep x y
  | disable {x : Coupled} {r} (h : disable_resource x.resource = ok (Ok r)) :
      LinkedStep x {x with resource := r}
  | enable {x : Coupled} {r} (h : enable_resource x.resource = ok (Ok r)) :
      LinkedStep x {x with resource := r}
  | recover {x : Coupled} {r} (c : StopConfirmation)
      (h : recover_resource x.resource c = ok (Ok r)) : LinkedStep x {x with resource := r}
  | refused {x : Coupled} {err}
      (h : grant_resource x.resource = ok (Err err) ∨
        disable_resource x.resource = ok (Err err) ∨ enable_resource x.resource = ok (Err err) ∨
        (∃ c, recover_resource x.resource c = ok (Err err)) ∨
        (∃ op n d, runCoupled x op n d = ok (Err err))) : LinkedStep x x

inductive LinkedHistory : Coupled → Coupled → Prop
  | nil (x) : LinkedHistory x x
  | cons {x y z} (step : LinkedStep x y) (rest : LinkedHistory y z) : LinkedHistory x z

end HaligwardLeaseCore.Proofs.SpecModel
