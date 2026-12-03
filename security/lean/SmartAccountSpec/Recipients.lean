/-
Section 5 of `security/invariants.md`: Theorem 5.
-/
import SmartAccountSpec.Spending

namespace SmartAccountSpec

/-- The terms of the document about the recipients of a token policy. -/
structure Payees (State Key Payload Ctxs Token Policy Addr : Type) where
  /-- The policy names recipients. -/
  names : Policy → Prop
  named : Policy → Addr → Prop
  /-- The `to` argument of each `transfer` context. -/
  targets : Ctxs → List Addr
  /-- A call that the authorization covers pays this address. -/
  pays : State → Event Key Payload Ctxs Token → Addr → Prop

variable {State Signer Key PubKey Member Payload Nonce Ctxs Token Policy Record Addr : Type}
variable (w : World State Signer Key PubKey Member Payload Nonce Ctxs Token Policy Record)
variable (r : Payees State Key Payload Ctxs Token Policy Addr)

def SL_12 : Prop :=
  ∀ s i c pol, w.charged s i c = some pol → r.names pol →
    ∀ a ∈ r.targets c, r.named pol a

/-- E-2 with E-8 and SL-2: each call that pays under the authorization is a `transfer`
context of the list, and it pays its `to` argument. -/
def E_2_8_to : Prop :=
  ∀ s p S c i mv s' pol, w.step s (.auth p S c i mv) s' → w.charged s i c = some pol →
    ∀ a, r.pays s (.auth p S c i mv) a → a ∈ r.targets c

def Theorem_5 : Prop :=
  ∀ s p S c i mv s' pol, w.step s (.auth p S c i mv) s' → w.charged s i c = some pol →
    r.names pol → ∀ a, r.pays s (.auth p S c i mv) a → r.named pol a

theorem theorem_5 (hSL_12 : SL_12 w r) (hE_2_8 : E_2_8_to w r) : Theorem_5 w r := by
  intro s p S c i mv s' pol hstep hcharged hnames a hpays
  exact hSL_12 s i c pol hcharged hnames a
    (hE_2_8 s p S c i mv s' pol hstep hcharged a hpays)

end SmartAccountSpec
