import HaligwardLeaseCore.Proofs.SpecModel

open Aeneas Aeneas.Std Result haligward_lease_core types core.result.Result

namespace HaligwardLeaseCore.Proofs.Rbac

open Common SpecModel

open rbac

def ownerAction (a : LeaseAction) : Prop :=
  a = .LeaseRenew ∨ a = .LeaseCancel ∨ a = .LeaseRelease

def globalAction (a : LeaseAction) : Prop :=
  a = .RbacGrant ∨ a = .RbacRevoke ∨ a = .RbacList

def poolAction (a : LeaseAction) : Prop :=
  a = .ResourceAdd ∨ a = .ResourceDisable ∨ a = .ResourceEnable ∨
  a = .ResourceRecover ∨ a = .PoolConfigure ∨ a = .LeaseEvict

/-- A state change is committed only after successful authorization. -/
def guarded {α : Type} (x : RbacEvalInput) (update : α → α) (state : α) : Result α := do
  let response ← evaluate_rbac x
  match response with
  | .Ok _ => ok (update state)
  | .Err _ => ok state

private theorem denied (x : RbacEvalInput) (h : evalRbac x = false) :
    evaluate_rbac x = ok (Err .Forbidden) := by
  rw [evaluate_rbac_refines_spec, h]
  rfl

private theorem zero_roles (x : RbacEvalInput) (g : x.global_role = .None)
    (s : x.scoped_role = .None) : evalRbac x = false := by
  unfold evalRbac
  rw [g, s]
  cases x.action <;> cases x.target_found <;> cases x.has_target_tag <;>
    simp [found, missing, granted, admin, consumer]

private theorem scoped_watcher (x : RbacEvalInput) (g : x.global_role = .None)
    (s : x.scoped_role = .Watcher) (mutation : is_mutating_action x.action = ok true) :
    evalRbac x = false := by
  unfold evalRbac
  rw [g, s]
  cases ha : x.action <;> simp [ha, is_mutating_action] at mutation
  all_goals cases x.target_found <;> cases x.has_target_tag <;>
    simp [missing, found, granted, consumer, admin]

/-- Missing targets use global authority. The acquire and service fallback
also needs the action-specific grant bit, even for an authenticated user. -/
private theorem missing_tiers (x : RbacEvalInput) (h : x.target_found = false) :
    (x.global_role = .None → evaluate_rbac x = ok (Err .Forbidden)) ∧
    (x.global_role = .Watcher → (x.action = .LeaseWait ∨ ownerAction x.action ∨
      poolAction x.action ∨ globalAction x.action ∨
      (x.action = .LeaseAcquire ∧ x.has_any_grant_for_action = false)) →
      evaluate_rbac x = ok (Err .Forbidden)) ∧
    (x.global_role = .Consumer → (poolAction x.action ∨ globalAction x.action) →
      evaluate_rbac x = ok (Err .Forbidden)) := by
  refine ⟨?_, ?_, ?_⟩
  · intro g
    apply denied
    unfold evalRbac
    rw [g, h]
    cases x.action <;> simp [missing, granted, admin, consumer]
  · intro g a
    apply denied
    cases ha : x.action <;> simp [ha, ownerAction, poolAction, globalAction] at a
    all_goals simp [evalRbac, g, h, ha, missing, admin, consumer, a]
  · intro g a
    apply denied
    cases ha : x.action <;> simp [ha, poolAction, globalAction] at a
    all_goals simp [evalRbac, g, h, ha, missing, admin]

theorem watcher_mutation_isolation (x : RbacEvalInput) :
    (rbac.is_mutating_action x.action = ok true ↔
      poolAction x.action ∨ ownerAction x.action ∨ x.action = .LeaseAcquire ∨
      x.action = .LeaseWait ∨ x.action = .RbacGrant ∨ x.action = .RbacRevoke) ∧
    ((x.global_role = .None ∨ x.global_role = .Watcher) →
      (x.scoped_role = .None ∨ x.scoped_role = .Watcher) →
      (x.target_found = false → x.action = .LeaseAcquire → x.has_any_grant_for_action = false) →
      rbac.is_mutating_action x.action = ok true →
      rbac.evaluate_rbac x = ok (Err .Forbidden)) := by
  constructor
  · cases x.action <;> simp [is_mutating_action, poolAction, ownerAction]
  · intro hg hs hmiss mutation
    apply denied
    have ag : admin x.global_role = false := by rcases hg with h | h <;> simp [h, admin]
    have cg : consumer x.global_role = false := by rcases hg with h | h <;> simp [h, consumer]
    have lo : admin (if x.has_target_tag then x.scoped_role else .None) = false ∧
        consumer (if x.has_target_tag then x.scoped_role else .None) = false := by
      rcases hs with h | h <;> cases x.has_target_tag <;> simp [h, admin, consumer]
    cases ht : x.target_found
    · cases ha : x.action <;> simp [ha, is_mutating_action] at mutation
      all_goals simp [evalRbac, ht, ha, missing, ag, cg]
      simp [hmiss ht ha]
    · cases ha : x.action <;> simp [ha, is_mutating_action] at mutation
      all_goals simp [evalRbac, ht, ha, found, ag, lo.1, lo.2]

theorem rbac_default_deny_and_ownership_isolation (x : RbacEvalInput) :
    (rbac.evaluate_rbac x = ok (Ok ()) ↔ evalRbac x = true) ∧
    (rbac.evaluate_rbac x = ok (Err .Forbidden) ↔ evalRbac x = false) ∧
    (∀ (α : Type) (update : α → α) (state : α), evalRbac x = false →
      guarded x update state = ok state) ∧
    (x.is_guest_or_disabled = true ∨ x.requester_matches_sub = false →
      rbac.evaluate_rbac x = ok (Err .Forbidden)) ∧
    (x.global_role = .None → x.scoped_role = .None →
      rbac.evaluate_rbac x = ok (Err .Forbidden)) ∧
    (x.global_role = .None → x.scoped_role = .Watcher → is_mutating_action x.action = ok true →
      rbac.evaluate_rbac x = ok (Err .Forbidden)) ∧
    (x.target_found = true → x.scoped_role = .Consumer → x.is_owner = false →
      ownerAction x.action → rbac.evaluate_rbac x = ok (Err .Forbidden)) ∧
    (x.target_found = false →
      (x.global_role = .None → rbac.evaluate_rbac x = ok (Err .Forbidden)) ∧
      (x.global_role = .Watcher → (x.action = .LeaseWait ∨ ownerAction x.action ∨
        poolAction x.action ∨ globalAction x.action ∨
        (x.action = .LeaseAcquire ∧ x.has_any_grant_for_action = false)) →
        rbac.evaluate_rbac x = ok (Err .Forbidden)) ∧
      (x.global_role = .Consumer → (poolAction x.action ∨ globalAction x.action) →
        rbac.evaluate_rbac x = ok (Err .Forbidden))) := by
  refine ⟨?_, ?_, ?_, ?_, fun g s => denied x (zero_roles x g s),
    fun g s h => denied x (scoped_watcher x g s h), ?_, missing_tiers x⟩
  · rw [evaluate_rbac_refines_spec]; cases evalRbac x <;> simp [permission]
  · rw [evaluate_rbac_refines_spec]; cases evalRbac x <;> simp [permission]
  · intro α f s h
    simp [guarded, denied x h]
  · rintro (h | h) <;> apply denied <;> simp [evalRbac, h]
  · intro t s o a
    apply denied
    rcases a with h | h | h <;> cases ht : x.has_target_tag <;>
      simp [evalRbac, t, s, o, h, ht, found, admin]

theorem rbac_admin_tier_isolation (x : RbacEvalInput) :
    (globalAction x.action → (rbac.evaluate_rbac x = ok (Ok ()) ↔
      x.is_guest_or_disabled = false ∧ x.requester_matches_sub = true ∧ x.global_role = .Admin)) ∧
    (poolAction x.action → (rbac.evaluate_rbac x = ok (Ok ()) ↔
      x.is_guest_or_disabled = false ∧ x.requester_matches_sub = true ∧
      if x.target_found then x.has_target_tag = true ∧ x.scoped_role = .Admin
      else x.global_role = .Admin)) := by
  have ha (g : EffectiveRole) : admin g = true ↔ g = .Admin := by cases g <;> simp [admin]
  rw [(rbac_default_deny_and_ownership_isolation x).1]
  constructor
  · rintro (h | h | h) <;> simp [evalRbac, h, found, missing, ha, and_assoc]
  · rintro (h | h | h | h | h | h) <;> cases ht : x.target_found <;>
      cases hs : x.has_target_tag <;> simp [evalRbac, h, ht, hs, found, missing, ha, and_assoc]

def afterRevoke (n : Int) (global : Bool) : Verdict Bool → Int
  | .Ok true => if global then n - 1 else n
  | _ => n

/-- The count is sampled before the operation. A refusal or absent grant
leaves it unchanged. A grant increments it only for a new global admin. -/
inductive AdminTrace : Int → Int → Prop
  | nil (n) : AdminTrace n n
  | grant {n m} (newAdmin : Bool) (rest : AdminTrace (if newAdmin then n+1 else n) m) :
      AdminTrace n m
  | revoke (n : Std.I64) (existsGrant global : Bool) (answer : Verdict Bool) {m}
      (checked : evaluate_rbac_revoke_checked existsGrant global n = ok answer)
      (rest : AdminTrace (afterRevoke n.val global answer) m) : AdminTrace n.val m

private theorem revoke_result (ex g : Bool) (n : Std.I64) :
    evaluate_rbac_revoke_checked ex g n =
      ok (if !ex then Ok false else
        if g && n.val ≤ 1 then Err .InvalidTransition else Ok true) := by
  cases ex <;> cases g <;> simp [evaluate_rbac_revoke_checked, evaluate_rbac_revoke,
    try_branch_ok]
  split <;> simp_all [try_branch_ok, try_branch_err, from_residual_err]

private theorem live {n m : Int} (tr : AdminTrace n m) (start : 1 ≤ n) : 1 ≤ m := by
  induction tr with
  | nil => exact start
  | grant _ _ ih => apply ih; split <;> omega
  | revoke n ex g a checked _ ih =>
    apply ih
    rw [revoke_result, Result.ok.injEq] at checked
    subst a
    cases ex <;> cases g <;> by_cases h : n.val ≤ 1 <;>
      simp [h, afterRevoke] <;> omega

structure DurableAdminStore where
  globalAdmins : List String
  auditSeq : Nat
  unique : globalAdmins.Nodup

/-- Encode the exact count up to the i64 ceiling. Saturation above that
ceiling preserves the only comparison made by the extracted guard. -/
def adminCount (st : DurableAdminStore) : Std.I64 :=
  I64.ofIntCore (min (st.globalAdmins.length : Int) 9223372036854775807)
    (by simp [IScalarTy.numBits])

private theorem count_gt (st : DurableAdminStore) :
    1 < (adminCount st).val ↔ 1 < st.globalAdmins.length := by
  unfold adminCount
  rw [I64.ofInt_val_eq]
  omega

def applyGrant (st : DurableAdminStore) (g : String) : DurableAdminStore :=
  if h : g ∈ st.globalAdmins then st
  else ⟨g :: st.globalAdmins, st.auditSeq + 1, List.nodup_cons.mpr ⟨h, st.unique⟩⟩

def eraseAdmin (st : DurableAdminStore) (g : String) : DurableAdminStore :=
  ⟨st.globalAdmins.erase g, st.auditSeq + 1, st.unique.erase g⟩

def applyRevoke (st : DurableAdminStore) (g : String) :
    Result (Verdict Bool × DurableAdminStore) := do
  let answer ← rbac.evaluate_rbac_revoke_checked (decide (g ∈ st.globalAdmins)) true (adminCount st)
  match answer with
  | .Ok true => ok (answer, eraseAdmin st g)
  | _ => ok (answer, st)

private theorem unchanged (st : DurableAdminStore) (g : String) (v : Verdict Bool)
    (h : evaluate_rbac_revoke_checked (decide (g ∈ st.globalAdmins)) true (adminCount st) = ok v)
    (no : (∃ err, v = Err err) ∨ v = Ok false) :
    applyRevoke st g = ok (v, st) := by
  unfold applyRevoke
  rw [h, bind_ok]
  rcases no with ⟨_, rfl⟩ | rfl <;> rfl

private theorem revoke_exact (st : DurableAdminStore) (g : String) :
    applyRevoke st g = ok (
      if g ∈ st.globalAdmins then
        if 1 < st.globalAdmins.length then (Ok true, eraseAdmin st g)
        else (Err .InvalidTransition, st)
      else (Ok false, st)) := by
  by_cases mem : g ∈ st.globalAdmins
  · by_cases enough : 1 < st.globalAdmins.length
    · simp [applyRevoke, revoke_result, mem, enough, not_le.mpr ((count_gt st).mpr enough)]
    · have small := le_of_not_gt (mt (count_gt st).mp enough)
      simp [applyRevoke, revoke_result, mem, enough, small]
  · simp [applyRevoke, revoke_result, mem]

/-- Actors are authenticated global admins in the pre-operation table. -/
inductive AdminHistory : DurableAdminStore → DurableAdminStore → Prop
  | nil (st) : AdminHistory st st
  | grant {st last actor} (g : String) (auth : actor ∈ st.globalAdmins)
      (tail : AdminHistory (applyGrant st g) last) : AdminHistory st last
  | revoke {st mid last actor v} (g : String) (auth : actor ∈ st.globalAdmins)
      (checked : applyRevoke st g = ok (v, mid)) (tail : AdminHistory mid last) :
      AdminHistory st last

private theorem preserved {st last : DurableAdminStore} (tr : AdminHistory st last)
    (start : 1 ≤ st.globalAdmins.length) : 1 ≤ last.globalAdmins.length := by
  induction tr with
  | nil => exact start
  | grant g _ _ ih =>
    apply ih
    unfold applyGrant
    split <;> simp_all
  | @revoke st mid last actor v g _ checked _ ih =>
    apply ih
    rw [revoke_exact, Result.ok.injEq] at checked
    split_ifs at checked <;> cases checked
    · have mem : g ∈ st.globalAdmins := by assumption
      simp only [eraseAdmin, List.length_erase_of_mem mem]
      omega
    all_goals exact start

theorem last_global_admin_self_lockout_guard (ex g : Bool) (n : Std.I64) :
    (rbac.evaluate_rbac_revoke_checked ex g n = ok (Err .InvalidTransition) ↔
      ex = true ∧ g = true ∧ n.val ≤ 1) ∧
    (rbac.evaluate_rbac_revoke_checked ex g n = ok (Ok false) ↔ ex = false) ∧
    (rbac.evaluate_rbac_revoke_checked ex g n = ok (Ok true) ↔
      ex = true ∧ (g = false ∨ 1 < n.val)) ∧
    (∀ a b, AdminTrace a b → 1 ≤ a → 1 ≤ b) ∧
    (∀ (st : DurableAdminStore) g v,
      rbac.evaluate_rbac_revoke_checked (decide (g ∈ st.globalAdmins)) true (adminCount st) = ok v →
      (∃ err, v = Err err) ∨ v = Ok false → applyRevoke st g = ok (v, st)) ∧
    (∀ st last, AdminHistory st last → 1 ≤ st.globalAdmins.length → 1 ≤ last.globalAdmins.length) ∧
    (∀ (st : DurableAdminStore) s, 1 ≤ st.globalAdmins.length → s ∉ st.globalAdmins →
      ∃ old mid last, old ∈ st.globalAdmins ∧ mid = applyGrant st s ∧ s ∈ mid.globalAdmins ∧
        2 ≤ mid.globalAdmins.length ∧
        applyRevoke mid old = ok (Ok true, last) ∧ old ∉ last.globalAdmins ∧
        s ∈ last.globalAdmins ∧ 1 ≤ last.globalAdmins.length ∧
        last.auditSeq = st.auditSeq + 2 ∧ AdminHistory st last) := by
  refine ⟨?_, ?_, ?_, fun _ _ => live, unchanged, fun _ _ => preserved, ?_⟩
  · rw [revoke_result]; cases ex <;> cases g <;> simp
  · rw [revoke_result]; cases ex <;> cases g <;> simp; split <;> simp_all
  · rw [revoke_result]; cases ex <;> cases g <;> simp
  · intro st s start fresh
    obtain ⟨old, mem⟩ := List.exists_mem_of_ne_nil st.globalAdmins (show st.globalAdmins ≠ [] from
      fun h => by simp [h] at start)
    let mid := applyGrant st s
    have added : s ∈ mid.globalAdmins := by simp [mid, applyGrant, fresh]
    have kept : old ∈ mid.globalAdmins := by simp [mid, applyGrant, fresh, mem]
    have enough : 1 < mid.globalAdmins.length := by simp [mid, applyGrant, fresh]; omega
    have success : applyRevoke mid old = ok (Ok true, eraseAdmin mid old) := by
      simp [revoke_exact, kept, enough]
    have trace : AdminHistory st (eraseAdmin mid old) :=
      .grant s mem (.revoke old added success (.nil _))
    have ne : s ≠ old := fun h => fresh (h.symm ▸ mem)
    exact ⟨old, mid, eraseAdmin mid old, mem, rfl, added, enough, success,
      mid.unique.not_mem_erase, (List.mem_erase_of_ne ne).mpr added, preserved trace start,
      by simp [eraseAdmin, mid, applyGrant, fresh], trace⟩

end HaligwardLeaseCore.Proofs.Rbac
