import Lean
import HaligwardLeaseCore.Proofs

/-!
Kernel Axiom Hygiene Gate (`CONF-004`).
Verifies every required safety theorem in `HaligwardLeaseCore.Proofs` depends
strictly on Lean 4's three standard axioms `{propext, Classical.choice, Quot.sound}`
with zero unfinished proofs or opaque Charon/Aeneas extraction axioms.
-/

namespace HaligwardLeaseCore.CheckAxioms

open Lean

private def allowedAxioms : List Name :=
  [``propext, ``Classical.choice, ``Quot.sound]

private def requiredTheorems : List Name :=
  [ ``HaligwardLeaseCore.Proofs.fencing_strictly_monotonic
  , ``HaligwardLeaseCore.Proofs.fencing_saturation_disables
  , ``HaligwardLeaseCore.Proofs.manual_single_active_lease_exclusion
  , ``HaligwardLeaseCore.Proofs.command_pool_fail_closed
  , ``HaligwardLeaseCore.Proofs.terminal_states_irreversible
  , ``HaligwardLeaseCore.Proofs.monotonic_deadline_inclusive_expiry
  , ``HaligwardLeaseCore.Proofs.renewal_bounded_by_caps
  , ``HaligwardLeaseCore.Proofs.cancel_vs_grant_mutual_exclusion
  , ``HaligwardLeaseCore.Proofs.rbac_default_deny_and_ownership_isolation
  , ``HaligwardLeaseCore.Proofs.last_global_admin_self_lockout_guard
  , ``HaligwardLeaseCore.Proofs.pool_policy_bounds_sound
  , ``HaligwardLeaseCore.Proofs.waiter_outranks_strict_order
  , ``HaligwardLeaseCore.Proofs.queue_sequence_exhaustion_fail_closed
  , ``HaligwardLeaseCore.Proofs.rbac_admin_tier_isolation
  , ``HaligwardLeaseCore.Proofs.disable_if_saturated_sound
  , ``HaligwardLeaseCore.Proofs.acquire_wait_strict_bounds_sound
  , ``HaligwardLeaseCore.Proofs.release_evict_and_renew_input_sound
  ]

#eval show MetaM Unit from do
  for thm in requiredTheorems do
    let axioms ← collectAxioms thm
    for ax in axioms do
      if !allowedAxioms.contains ax then
        throwError "FORBIDDEN AXIOM {ax} used by theorem {thm}"

end HaligwardLeaseCore.CheckAxioms
