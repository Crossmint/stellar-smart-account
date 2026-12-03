/-
Section 4 of `security/invariants.md`: Theorem 3.
-/
import SmartAccountSpec.Authorization

namespace SmartAccountSpec

variable {State Signer Key PubKey Member Payload Nonce Ctxs Token Policy Record : Type}
variable (w : World State Signer Key PubKey Member Payload Nonce Ctxs Token Policy Record)
variable [DecidableEq Key]

/-- The change of the configuration that the document gives to one call. -/
def Change.apply (keyOf : Signer → Key) :
    Change Signer Key → (Key → Option Signer) → (Key → Option Signer)
  | .add sg, cfg => fun k => if k = keyOf sg then some sg else cfg k
  | .update sg, cfg => fun k => if k = keyOf sg then some sg else cfg k
  | .revoke key, cfg => fun k => if k = key then none else cfg k

/-- The change of the configuration that the document gives to one event. -/
def effect : Event Key Payload Ctxs Token → (Key → Option Signer) → (Key → Option Signer)
  | .auth _ _ c _ _, cfg => (w.changes c).foldl (fun cfg ch => ch.apply w.keyOf cfg) cfg
  | _, cfg => cfg

/-- CF-3 with E-2: an authorization changes the configuration by exactly the changes of its
context list. -/
def CF_3 : Prop :=
  ∀ s p S c sel mv s', w.step s (.auth p S c sel mv) s' → ¬ w.revision c →
    w.config s' = (w.changes c).foldl (fun cfg ch => ch.apply w.keyOf cfg) (w.config s)

def CF_5 : Prop := ¬ w.temporary

def AU_12 : Prop := ∀ s s', ¬ w.step s (.direct .unlisted) s'

def E_4 : Prop := ∀ s s', w.step s .failed s' → SameStorage w s s'

def E_5 : Prop := ∀ s s', w.step s .foreign s' → SameStorage w s s'

def E_7 : Prop := ¬ w.temporary → ∀ s s', w.step s .time s' → SameStorage w s s'

def E_18 : Prop := ∀ s s', ¬ w.step s (.direct .reserved) s'

def Theorem_3 : Prop :=
  -- The configuration is the first configuration, changed by the authorized calls in order.
  (∀ s₀ es s, Run w s₀ es s → (∀ e ∈ es, oneRevision w e) →
    w.config s = es.foldl (fun cfg e => effect w e cfg) (w.config s₀)) ∧
  -- Each change has the approval of an Admin.
  (∀ s p S c sel mv s', Reach w s → w.step s (.auth p S c sel mv) s' → w.changes c ≠ [] →
    ∃ sg, w.config s sel = some sg ∧ w.role sg = .admin ∧ ¬ w.expired s sel ∧ Gave w sg p) ∧
  -- Only an authorization changes a spend record.
  (∀ s e s', w.step s e s' → w.spent s' ≠ w.spent s → ∃ p S c sel mv, e = .auth p S c sel mv)

theorem config_step (hCF_3 : CF_3 w) (hCF_5 : CF_5 w) (hAU_7 : AU_7 w) (hAU_12 : AU_12 w)
    (hE_4 : E_4 w) (hE_5 : E_5 w) (hE_7 : E_7 w) (hE_18 : E_18 w) :
    ∀ s e s', w.step s e s' → oneRevision w e → w.config s' = effect w e (w.config s) := by
  intro s e s' hstep hrev
  cases e with
  | auth p S c sel mv => exact hCF_3 s p S c sel mv s' hstep hrev
  | direct entry =>
    cases entry with
    | management => exact absurd hstep (hAU_7.management s s')
    | read => exact (hAU_7.read s s' hstep).1
    | reserved => exact absurd hstep (hE_18 s s')
    | unlisted => exact absurd hstep (hAU_12 s s')
  | failed => exact (hE_4 s s' hstep).1
  | time => exact (hE_7 hCF_5 s s' hstep).1
  | foreign => exact (hE_5 s s' hstep).1

theorem config_run
    (hstep : ∀ s e s', w.step s e s' → oneRevision w e → w.config s' = effect w e (w.config s)) :
    ∀ {s es s'}, Run w s es s' → (∀ e ∈ es, oneRevision w e) →
      w.config s' = es.foldl (fun cfg e => effect w e cfg) (w.config s) := by
  intro s es s' hrun
  induction hrun with
  | nil s => intro _; rfl
  | cons h _ ih =>
    intro hrev
    have h1 := hstep _ _ _ h (hrev _ (List.mem_cons.mpr (Or.inl rfl)))
    have h2 := ih (fun e he => hrev e (List.mem_cons.mpr (Or.inr he)))
    simp only [List.foldl_cons]
    rw [← h1]
    exact h2

omit [DecidableEq Key] in
theorem records_step (hCF_5 : CF_5 w) (hAU_7 : AU_7 w) (hAU_12 : AU_12 w) (hE_4 : E_4 w)
    (hE_5 : E_5 w) (hE_7 : E_7 w) (hE_18 : E_18 w) :
    ∀ s e s', w.step s e s' → w.spent s' ≠ w.spent s →
      ∃ p S c sel mv, e = .auth p S c sel mv := by
  intro s e s' hstep hne
  cases e with
  | auth p S c sel mv => exact ⟨p, S, c, sel, mv, rfl⟩
  | direct entry =>
    cases entry with
    | management => exact absurd hstep (hAU_7.management s s')
    | read => exact absurd (hAU_7.read s s' hstep).2 hne
    | reserved => exact absurd hstep (hE_18 s s')
    | unlisted => exact absurd hstep (hAU_12 s s')
  | failed => exact absurd (hE_4 s s' hstep).2 hne
  | time => exact absurd (hE_7 hCF_5 s s' hstep).2 hne
  | foreign => exact absurd (hE_5 s s' hstep).2 hne

theorem theorem_3 (hT2 : Theorem_2 w) (hCF_3 : CF_3 w) (hCF_5 : CF_5 w) (hAU_7 : AU_7 w)
    (hAU_12 : AU_12 w) (hE_4 : E_4 w) (hE_5 : E_5 w) (hE_7 : E_7 w) (hE_18 : E_18 w) :
    Theorem_3 w := by
  refine ⟨?_, ?_, records_step w hCF_5 hAU_7 hAU_12 hE_4 hE_5 hE_7 hE_18⟩
  · intro s₀ es s hrun
    exact config_run w (config_step w hCF_3 hCF_5 hAU_7 hAU_12 hE_4 hE_5 hE_7 hE_18) hrun
  · intro s p S c sel mv s' hreach hstep hch
    obtain ⟨hsign, ⟨hsel, hperm⟩, _⟩ := hT2 s p S c sel mv s' hreach hstep
    obtain ⟨sg, hsg, hrole⟩ := hAU_7.admin s sel c hperm (hAU_7.selfCall c hch)
    obtain ⟨sg', hsg', hexp, hgave⟩ := hsign sel hsel
    have heq : sg' = sg := Option.some.inj (hsg'.symm.trans hsg)
    subst heq
    exact ⟨sg', hsg, hrole, hexp, hgave⟩

end SmartAccountSpec
