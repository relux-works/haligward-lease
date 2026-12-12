import Lean
import HaligwardLeaseCore.Proofs

/-!
Kernel Axiom Hygiene Gate (`CONF-004`).
Verifies every required safety theorem in `HaligwardLeaseCore.Proofs` depends
strictly on Lean 4's three standard axioms `{propext, Classical.choice, Quot.sound}`
and rejects any additional assumptions introduced during extraction.
-/

namespace HaligwardLeaseCore.CheckAxioms

open Lean

private def allowedAxioms : List Name :=
  [``propext, ``Classical.choice, ``Quot.sound]

private def requiredTheorems : List Name :=
  [ ``HaligwardLeaseCore.Proofs.NonNegativeI64_parse_iff
  , ``HaligwardLeaseCore.Proofs.PositiveI64_parse_iff
  , ``HaligwardLeaseCore.Proofs.FencingToken_parse_iff
  , ``HaligwardLeaseCore.Proofs.LeaseFencingToken_parse_iff
  , ``HaligwardLeaseCore.Proofs.parse_wait_spec_iff
  , ``HaligwardLeaseCore.Proofs.parse_max_active_cap_iff
  , ``HaligwardLeaseCore.Proofs.parse_max_active_patch_iff
  , ``HaligwardLeaseCore.Proofs.evaluate_rbac_refines_spec
  , ``HaligwardLeaseCore.Proofs.evaluate_acquire_policy_refines_spec
  , ``HaligwardLeaseCore.Proofs.coupled_fsm_refines_spec
  , ``HaligwardLeaseCore.Proofs.fencing_strictly_monotonic
  , ``HaligwardLeaseCore.Proofs.fencing_saturation_disables
  , ``HaligwardLeaseCore.Proofs.disable_if_saturated_sound
  , ``HaligwardLeaseCore.Proofs.manual_single_active_lease_exclusion
  , ``HaligwardLeaseCore.Proofs.command_pool_fail_closed
  , ``HaligwardLeaseCore.Proofs.pool_policy_bounds_sound
  , ``HaligwardLeaseCore.Proofs.acquire_wait_strict_bounds_sound
  , ``HaligwardLeaseCore.Proofs.waiter_outranks_strict_order
  , ``HaligwardLeaseCore.Proofs.queue_sequence_exhaustion_fail_closed
  , ``HaligwardLeaseCore.Proofs.direct_acquire_and_class_promotion_sound
  , ``HaligwardLeaseCore.Proofs.acquire_policy_precedence_and_overlap_witnesses
  , ``HaligwardLeaseCore.Proofs.terminal_states_irreversible
  , ``HaligwardLeaseCore.Proofs.monotonic_deadline_inclusive_expiry
  , ``HaligwardLeaseCore.Proofs.cancel_vs_grant_mutual_exclusion
  , ``HaligwardLeaseCore.Proofs.release_evict_and_renew_input_sound
  , ``HaligwardLeaseCore.Proofs.eviction_prevents_renewal
  , ``HaligwardLeaseCore.Proofs.renewal_bounded_by_caps
  , ``HaligwardLeaseCore.Proofs.watcher_mutation_isolation
  , ``HaligwardLeaseCore.Proofs.rbac_default_deny_and_ownership_isolation
  , ``HaligwardLeaseCore.Proofs.rbac_admin_tier_isolation
  , ``HaligwardLeaseCore.Proofs.last_global_admin_self_lockout_guard
  , ``HaligwardLeaseCore.Proofs.scope_validators_sound
  , ``HaligwardLeaseCore.Proofs.pattern_bounds
  , ``HaligwardLeaseCore.Proofs.scope_matches_sound
  , ``HaligwardLeaseCore.Proofs.subject_matches_sound
  , ``HaligwardLeaseCore.Proofs.prefix_boundary
  , ``HaligwardLeaseCore.Proofs.role_aggregation_and_seallink_level_sound
  , ``HaligwardLeaseCore.Proofs.claim_times_skew_sound
  ]

/-- Step C checks manifest entries against the gate. Also enforce the
reverse inclusion, so removing the last binding of any theorem fails here. -/
private def manifestTheorems : IO (List String) := do
  let src ← IO.FS.readFile "proof-manifest.json"
  let doc ← IO.ofExcept (Json.parse src)
  let proven ← IO.ofExcept (doc.getObjVal? "proven" >>= Json.getArr?)
  proven.toList.mapM fun row => IO.ofExcept (row.getObjVal? "lean_theorem" >>= Json.getStr?)

#eval show MetaM Unit from do
  let bound ← manifestTheorems
  let gated := requiredTheorems.map (·.toString)
  unless gated.eraseDups.length == gated.length do
    throwError "Duplicate theorem in the required list"
  for entry in bound do
    unless gated.contains entry do
      throwError "Ungated manifest theorem {entry}"
  for thm in requiredTheorems do
    unless bound.contains thm.toString do
      throwError "Missing manifest binding for {thm}"
    let axioms ← collectAxioms thm
    for ax in axioms do
      if !allowedAxioms.contains ax then
        throwError "FORBIDDEN AXIOM {ax} used by theorem {thm}"

end HaligwardLeaseCore.CheckAxioms
