/-
Section 8 of `security/invariants.md`: Theorem 9.

`approved` is the authorization of the caller for `exec` with one list. E-1 and E-2 make it
bind that list, so the model has no formula for them.
-/
namespace SmartAccountSpec.Mc

/-- The terms of the document about one `Multicall::exec` call. -/
structure Batch (Call Addr : Type) where
  caller : Addr
  calls : List Call
  /-- The calls that `exec` made, in their order. -/
  made : List Call
  /-- `exec` returned with success. -/
  completed : Prop
  /-- A call with `allow_failure = false` failed. -/
  strictFailed : Prop
  /-- The batch changed a state. -/
  changed : Prop
  /-- The address gave an authorization that covers `exec` with this list. -/
  approved : Addr → List Call → Prop
  /-- A call of the batch used an authority that the `Multicall` contract holds. -/
  ownAuthority : Prop

variable {Call Addr : Type} (b : Batch Call Addr)

def MC_1 : Prop := b.completed → b.approved b.caller b.calls

structure MC_2 : Prop where
  reverts : b.strictFailed → ¬ b.changed
  strict : b.completed → ¬ b.strictFailed

def MC_3 : Prop := b.completed → b.made = b.calls

def E_15 : Prop := ¬ b.ownAuthority

def Theorem_9 : Prop :=
  (b.completed → b.made = b.calls ∧ b.approved b.caller b.calls ∧ ¬ b.strictFailed) ∧
  ¬ b.ownAuthority ∧
  (b.changed → ¬ b.strictFailed)

theorem theorem_9 (hMC_1 : MC_1 b) (hMC_2 : MC_2 b) (hMC_3 : MC_3 b) (hE_15 : E_15 b) :
    Theorem_9 b :=
  ⟨fun h => ⟨hMC_3 h, hMC_1 h, hMC_2.strict h⟩, hE_15,
    fun hchanged hfailed => hMC_2.reverts hfailed hchanged⟩

end SmartAccountSpec.Mc
