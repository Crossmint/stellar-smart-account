/-
Section 6 of `security/invariants.md`: Theorem 6.

"Can" is a predicate in this model: `canProve`, `canAuthorize` and the existence of a step.
`valid` has each reason for which LV-8 lets a management call fail, so the model has no
formula for LV-3, LV-4, SL-9 and E-10. UP-1 is in the model of section 7.
-/
import SmartAccountSpec.Continuity

namespace SmartAccountSpec

/-- The terms of the document about what a signer can do. -/
structure Live (State Signer Key Ctxs : Type) where
  pending : State → Prop
  /-- The signer can give a proof that verifies. -/
  canProve : Signer → Prop
  /-- Each installed plugin accepts an authorization of this list. -/
  pluginsAccept : State → Ctxs → Prop
  /-- The signers of the set can make `__check_auth` succeed for this list. -/
  canAuthorize : State → List Key → Ctxs → Prop
  /-- The list is in the policies of the limited signer. -/
  withinPolicy : State → Key → Ctxs → Prop
  /-- No reason of LV-8 stops this change in this state. -/
  valid : State → Change Signer Key → Prop
  /-- The context list of the one management call that makes this change. -/
  callOf : Change Signer Key → Ctxs
  /-- Each call of the list succeeds when the account authorizes it. -/
  callsSucceed : State → Ctxs → Prop

variable {State Signer Key PubKey Member Payload Nonce Ctxs Token Policy Record : Type}
variable (w : World State Signer Key PubKey Member Payload Nonce Ctxs Token Policy Record)
variable (l : Live State Signer Key Ctxs)

def LV_1 : Prop :=
  ∀ s, Reach w s → ∃ k sg, w.config s k = some sg ∧ w.role sg = .admin

def LV_2 : Prop :=
  ∀ s, Reach w s → ∀ k sg, w.config s k = some sg → w.singleKey sg = none → l.canProve sg

def LV_5 : Prop :=
  ∀ s k sg c, w.config s k = some sg → w.role sg = .limited → l.withinPolicy s k c →
    w.permits s k c

/-- LV-6: the account counts each valid approval, and then it accepts the authorization when
one signer of the set permits the list. -/
def LV_6 : Prop :=
  ∀ s S c, ¬ l.pending s → S ≠ [] →
    (∀ k ∈ S, ∃ sg, w.config s k = some sg ∧ ¬ w.expired s k ∧ l.canProve sg) →
    (∃ k ∈ S, w.permits s k c) → l.pluginsAccept s c → l.canAuthorize s S c

structure LV_7 : Prop where
  admin : ∀ s k sg c, w.config s k = some sg → w.role sg = .admin → w.permits s k c
  unrestricted : ∀ s k sg c, w.config s k = some sg → w.role sg = .unrestricted →
    ¬ w.selfCall c → w.permits s k c

def LV_8 : Prop := ∀ s ch, l.valid s ch → l.callsSucceed s (l.callOf ch)

def UP_9 : Prop := ∀ s, Reach w s → l.pending s → ∃ e s', w.step s e s' ∧ ¬ l.pending s'

def E_11 : Prop := ∀ s c, l.pluginsAccept s c

/-- E-17: a registered signer with one key can sign. -/
def E_17_can : Prop :=
  ∀ s, Reach w s → ∀ k sg pk, w.config s k = some sg → w.singleKey sg = some pk →
    l.canProve sg

/-- E-19 with E-1: a party sends the transaction with a new nonce, so an authorization that
the account accepts, with calls that succeed, takes place. -/
def E_19 : Prop :=
  ∀ s k c, l.canAuthorize s [k] c → l.callsSucceed s c →
    ∃ p mv s', w.step s (.auth p [k] c k mv) s'

/-- The role of the signer allows the list. -/
def Allowed (s : State) (k : Key) (sg : Signer) (c : Ctxs) : Prop :=
  w.role sg = .admin ∨ (w.role sg = .unrestricted ∧ ¬ w.selfCall c) ∨
    (w.role sg = .limited ∧ l.withinPolicy s k c)

theorem can_authorize (hLV_2 : LV_2 w l) (hLV_5 : LV_5 w l) (hLV_6 : LV_6 w l)
    (hLV_7 : LV_7 w) (hE_11 : E_11 l) (hE_17 : E_17_can w l) :
    ∀ s, Reach w s → ¬ l.pending s → ∀ k sg c, w.config s k = some sg → ¬ w.expired s k →
      Allowed w l s k sg c → l.canAuthorize s [k] c := by
  intro s hreach hpend k sg c hcfg hexp hallow
  have hprove : l.canProve sg := by
    cases hsk : w.singleKey sg with
    | some pk => exact hE_17 s hreach k sg pk hcfg hsk
    | none => exact hLV_2 s hreach k sg hcfg hsk
  have hperm : w.permits s k c := by
    unfold Allowed at hallow
    rcases hallow with h | ⟨h, hself⟩ | ⟨h, hpol⟩
    · exact hLV_7.admin s k sg c hcfg h
    · exact hLV_7.unrestricted s k sg c hcfg h hself
    · exact hLV_5 s k sg c hcfg h hpol
  refine hLV_6 s [k] c hpend (by simp) ?_ ⟨k, by simp, hperm⟩ (hE_11 s c)
  intro k' hk'
  have hkk : k' = k := by simpa using hk'
  rw [hkk]
  exact ⟨sg, hcfg, hexp, hprove⟩

variable [DecidableEq Key]

def Theorem_6 : Prop :=
  -- With no pending migration: an Admin exists, each signer can authorize what its role
  -- allows, and an Admin can make each valid change.
  (∀ s, Reach w s → ¬ l.pending s →
    (∃ k sg, w.config s k = some sg ∧ w.role sg = .admin) ∧
    (∀ k sg c, w.config s k = some sg → ¬ w.expired s k → Allowed w l s k sg c →
      l.canAuthorize s [k] c) ∧
    (∀ k sg ch, w.config s k = some sg → ¬ w.expired s k → w.role sg = .admin →
      l.valid s ch → ∃ p mv s', w.step s (.auth p [k] (l.callOf ch) k mv) s')) ∧
  -- A pending migration can end.
  (∀ s, Reach w s → l.pending s → ∃ e s', w.step s e s' ∧ ¬ l.pending s') ∧
  -- An event that is not a change by an Admin keeps each signer.
  (∀ s e s', w.step s e s' → oneRevision w e →
    (∀ p S c sel mv, e = .auth p S c sel mv → w.changes c = []) → w.config s' = w.config s)

theorem theorem_6 (hT3 : Theorem_3 w) (hLV_1 : LV_1 w) (hLV_2 : LV_2 w l) (hLV_5 : LV_5 w l)
    (hLV_6 : LV_6 w l) (hLV_7 : LV_7 w) (hLV_8 : LV_8 l) (hUP_9 : UP_9 w l) (hE_11 : E_11 l)
    (hE_17 : E_17_can w l) (hE_19 : E_19 w l) : Theorem_6 w l := by
  refine ⟨?_, hUP_9, ?_⟩
  · intro s hreach hpend
    have hauth := can_authorize w l hLV_2 hLV_5 hLV_6 hLV_7 hE_11 hE_17 s hreach hpend
    refine ⟨hLV_1 s hreach, hauth, ?_⟩
    intro k sg ch hcfg hexp hrole hvalid
    exact hE_19 s k (l.callOf ch) (hauth k sg _ hcfg hexp (Or.inl hrole)) (hLV_8 s ch hvalid)
  · intro s e s' hstep hrev hquiet
    have h := hT3.1 s [e] s' (Run.cons hstep (Run.nil s'))
      (by intro e' he'; rw [List.mem_singleton.mp he']; exact hrev)
    simp only [List.foldl_cons, List.foldl_nil] at h
    rw [h]
    cases e with
    | auth p S c sel mv => simp [effect, hquiet p S c sel mv rfl]
    | direct entry => rfl
    | failed => rfl
    | time => rfl
    | foreign => rfl

end SmartAccountSpec
