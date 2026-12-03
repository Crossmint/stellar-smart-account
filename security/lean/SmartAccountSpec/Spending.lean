/-
Section 5 of `security/invariants.md`: Theorem 4.

The model has unbounded integers, and `newWindow` is a primitive. Thus it has no formula for
SL-6, SL-9 and E-6. SL-10 is the quantifier "each authorization" in SL-1 and SL-2.
-/
import SmartAccountSpec.Continuity

namespace SmartAccountSpec

/-- The calls that run are a part of the list. With no amount below 0, they move the total
of the list or less. -/
theorem sum_sublist_le :
    ∀ {l₁ l₂ : List Int}, l₁.Sublist l₂ → (∀ a ∈ l₂, 0 ≤ a) → l₁.sum ≤ l₂.sum := by
  intro l₁ l₂ h
  induction h with
  | slnil => intro _; exact Int.le_refl _
  | cons a _ ih =>
    intro hpos
    have h1 := ih (fun b hb => hpos b (List.mem_cons.mpr (Or.inr hb)))
    have h2 := hpos a (List.mem_cons.mpr (Or.inl rfl))
    simp only [List.sum_cons]
    omega
  | cons_cons a _ ih =>
    intro hpos
    have h1 := ih (fun b hb => hpos b (List.mem_cons.mpr (Or.inr hb)))
    simp only [List.sum_cons]
    omega

variable {State Signer Key PubKey Member Payload Nonce Ctxs Token Policy Record : Type}
variable (w : World State Signer Key PubKey Member Payload Nonce Ctxs Token Policy Record)

def CF_2 : Prop :=
  ∀ s p S c i mv s', w.step s (.auth p S c i mv) s' → w.changes c = [] →
    ∀ k r, w.spent s' k r ≠ w.spent s k r →
      k = i ∧ ∃ pol, w.charged s i c = some pol ∧ r = w.record pol

structure SL_1 : Prop where
  sameWindow : ∀ s p S c i mv s' pol, w.step s (.auth p S c i mv) s' →
    w.charged s i c = some pol → ¬ w.newWindow s i pol →
      w.spent s' i (w.record pol) =
        w.spent s i (w.record pol) + (w.amounts c (w.token pol)).sum
  newWindow : ∀ s p S c i mv s' pol, w.step s (.auth p S c i mv) s' →
    w.charged s i c = some pol → w.newWindow s i pol →
      w.spent s' i (w.record pol) = (w.amounts c (w.token pol)).sum
  bound : ∀ s p S c i mv s' pol L, w.step s (.auth p S c i mv) s' →
    w.charged s i c = some pol → w.limit s i pol = some L → w.spent s' i (w.record pol) ≤ L

/-- SL-2 with AU-8: one policy of the selected signer permits the complete list, and the list
has transfers on the token of that policy only. -/
def SL_2 : Prop :=
  ∀ s p S c i mv s' sg, w.step s (.auth p S c i mv) s' → w.config s i = some sg →
    w.role sg = .limited → w.tokenOnly sg →
      ∃ pol, w.charged s i c = some pol ∧ w.has sg pol ∧
        ∀ x, x ≠ w.token pol → w.amounts c x = []

def SL_3 : Prop :=
  ∀ s, Reach w s → ∀ i sg pol pol', w.config s i = some sg → w.has sg pol → w.has sg pol' →
    w.live s pol → w.live s pol' → w.token pol = w.token pol' → pol = pol'

def SL_4 : Prop :=
  ∀ s, Reach w s → ∀ i sg pol pol', w.config s i = some sg → w.has sg pol → w.has sg pol' →
    w.record pol = w.record pol' → pol = pol'

def SL_5 : Prop :=
  ∀ s i c pol, w.charged s i c = some pol → ∀ a ∈ w.amounts c (w.token pol), 0 ≤ a

def SL_11 : Prop := ∀ s i c pol, w.charged s i c = some pol → w.live s pol

/-- E-2 with E-8: each call that moves a token under the authorization is a `transfer`
context of the list, and it moves its amount. -/
def E_2_8 : Prop :=
  ∀ s p S c i mv s' pol, w.step s (.auth p S c i mv) s' → w.charged s i c = some pol →
    ∀ x, ∃ ran : List Int, ran.Sublist (w.amounts c x) ∧ mv x = ran.sum

variable [DecidableEq Key]

/-- The amount of `x` that one event moves out for the signer `i`. -/
def gain (i : Key) (x : Token) : Event Key Payload Ctxs Token → Int
  | .auth _ _ _ sel mv => if sel = i then mv x else 0
  | _ => 0

def total (i : Key) (x : Token) (es : List (Event Key Payload Ctxs Token)) : Int :=
  (es.map (gain i x)).sum

/-- One step in a window of the policy `pol` of the signer `i`: the signer and the policy
stay, no new window starts, and no Admin changes the configuration. -/
def Calm (i : Key) (sg : Signer) (pol : Policy) (s : State)
    (e : Event Key Payload Ctxs Token) : Prop :=
  w.config s i = some sg ∧ w.live s pol ∧ ¬ w.newWindow s i pol ∧
    ∀ p S c sel mv, e = .auth p S c sel mv → w.changes c = []

inductive Window (i : Key) (sg : Signer) (pol : Policy) :
    State → List (Event Key Payload Ctxs Token) → State → Prop where
  | nil (s : State) : Window i sg pol s [] s
  | cons {s s₁ s₂ : State} {e : Event Key Payload Ctxs Token}
      {es : List (Event Key Payload Ctxs Token)} :
      w.step s e s₁ → Calm w i sg pol s e → Window i sg pol s₁ es s₂ →
        Window i sg pol s (e :: es) s₂

omit [DecidableEq Key] in
theorem window_reach {i : Key} {sg : Signer} {pol : Policy} :
    ∀ {s es s'}, Window w i sg pol s es s' → Reach w s → Reach w s' := by
  intro s es s' hwin
  induction hwin with
  | nil s => intro h; exact h
  | cons hstep _ _ ih => intro h; exact ih (Reach.step h hstep)

omit [DecidableEq Key] in
/-- The first charge of a window moves the amount of its record or less. -/
theorem first_charge (hSL_1 : SL_1 w) (hSL_5 : SL_5 w) (hE_2_8 : E_2_8 w) :
    ∀ s p S c i mv s' pol, w.step s (.auth p S c i mv) s' → w.charged s i c = some pol →
      w.newWindow s i pol → mv (w.token pol) ≤ w.spent s' i (w.record pol) := by
  intro s p S c i mv s' pol hstep hcharged hnew
  obtain ⟨ran, hsub, hmv⟩ := hE_2_8 s p S c i mv s' pol hstep hcharged (w.token pol)
  have h1 := hSL_1.newWindow s p S c i mv s' pol hstep hcharged hnew
  have h2 := sum_sublist_le hsub (hSL_5 s i c pol hcharged)
  omega

/-- One step of a window adds to the record the amount that the signer moves, or more. -/
theorem spend_step (hT3 : Theorem_3 w) (hCF_2 : CF_2 w) (hSL_1 : SL_1 w) (hSL_2 : SL_2 w)
    (hSL_3 : SL_3 w) (hSL_4 : SL_4 w) (hSL_5 : SL_5 w) (hSL_11 : SL_11 w) (hE_2_8 : E_2_8 w)
    (i : Key) (sg : Signer) (pol : Policy)
    (hrole : w.role sg = .limited) (htok : w.tokenOnly sg) (hhas : w.has sg pol) :
    ∀ s e s', Reach w s → w.step s e s' → Calm w i sg pol s e →
      w.spent s i (w.record pol) + gain i (w.token pol) e ≤ w.spent s' i (w.record pol) := by
  intro s e s' hreach hstep hcalm
  obtain ⟨hcfg, hlive, hwin, hquiet⟩ := hcalm
  by_cases hauth : ∃ p S c sel mv, e = .auth p S c sel mv
  · obtain ⟨p, S, c, sel, mv, he⟩ := hauth
    subst he
    have hch : w.changes c = [] := hquiet p S c sel mv rfl
    by_cases hsel : sel = i
    · subst hsel
      obtain ⟨pol', hcharged, hhas', hother⟩ :=
        hSL_2 s p S c sel mv s' sg hstep hcfg hrole htok
      obtain ⟨ran, hsub, hmv⟩ := hE_2_8 s p S c sel mv s' pol' hstep hcharged (w.token pol)
      have hgain : gain sel (w.token pol) (.auth p S c sel mv) = mv (w.token pol) := by
        simp [gain]
      rw [hgain]
      by_cases htk : w.token pol = w.token pol'
      · have hpol : pol = pol' :=
          hSL_3 s hreach sel sg pol pol' hcfg hhas hhas' hlive
            (hSL_11 s sel c pol' hcharged) htk
        subst hpol
        have h1 := hSL_1.sameWindow s p S c sel mv s' pol hstep hcharged hwin
        have h2 := sum_sublist_le hsub (hSL_5 s sel c pol hcharged)
        omega
      · rw [hother (w.token pol) htk] at hsub
        cases hsub
        have hsame : w.spent s' sel (w.record pol) = w.spent s sel (w.record pol) := by
          by_cases h : w.spent s' sel (w.record pol) = w.spent s sel (w.record pol)
          · exact h
          · obtain ⟨_, pol'', hc'', hr⟩ :=
              hCF_2 s p S c sel mv s' hstep hch sel (w.record pol) h
            have hpp : pol'' = pol' := Option.some.inj (hc''.symm.trans hcharged)
            subst hpp
            exact absurd
              (congrArg w.token (hSL_4 s hreach sel sg pol pol'' hcfg hhas hhas' hr)) htk
        simp at hmv
        omega
    · have hgain : gain i (w.token pol) (.auth p S c sel mv) = 0 := by
        simp [gain, hsel]
      have hsame : w.spent s' i (w.record pol) = w.spent s i (w.record pol) := by
        by_cases h : w.spent s' i (w.record pol) = w.spent s i (w.record pol)
        · exact h
        · exact absurd (hCF_2 s p S c sel mv s' hstep hch i (w.record pol) h).1.symm hsel
      omega
  · have hgain : gain i (w.token pol) e = 0 := by
      cases e with
      | auth p S c sel mv => exact absurd ⟨p, S, c, sel, mv, rfl⟩ hauth
      | direct entry => rfl
      | failed => rfl
      | time => rfl
      | foreign => rfl
    have hsame : w.spent s' = w.spent s :=
      Classical.byContradiction (fun h => hauth (hT3.2.2 s e s' hstep h))
    rw [hgain, hsame]
    omega

theorem window_total {i : Key} {sg : Signer} {pol : Policy}
    (hstep : ∀ s e s', Reach w s → w.step s e s' → Calm w i sg pol s e →
      w.spent s i (w.record pol) + gain i (w.token pol) e ≤ w.spent s' i (w.record pol)) :
    ∀ {s es s'}, Window w i sg pol s es s' → Reach w s →
      w.spent s i (w.record pol) + total i (w.token pol) es ≤ w.spent s' i (w.record pol) := by
  intro s es s' hwin
  induction hwin with
  | nil s => intro _; simp [total]
  | cons h hcalm _ ih =>
    intro hreach
    have h1 := hstep _ _ _ hreach h hcalm
    have h2 := ih (Reach.step hreach h)
    simp only [total, List.map_cons, List.sum_cons] at h2 ⊢
    omega

/-- For a limited signer `i` with token policies only, and its policy `pol`: the charge that
starts a window moves the limit or less. Each later charge of that window leaves the total
that `i` moved in the window at or below the limit at that time. -/
def Theorem_4 : Prop :=
  ∀ (i : Key) (sg : Signer) (pol : Policy), w.role sg = .limited → w.tokenOnly sg →
    w.has sg pol →
    ∀ s₀ p S c mv s₁, Reach w s₀ → w.step s₀ (.auth p S c i mv) s₁ →
      w.charged s₀ i c = some pol → w.newWindow s₀ i pol →
      (∀ L, w.limit s₀ i pol = some L → mv (w.token pol) ≤ L) ∧
      (∀ es s₂ p' S' c' mv' s₃ L, Window w i sg pol s₁ es s₂ →
        w.step s₂ (.auth p' S' c' i mv') s₃ → Calm w i sg pol s₂ (.auth p' S' c' i mv') →
        w.charged s₂ i c' = some pol → w.limit s₂ i pol = some L →
        mv (w.token pol) + total i (w.token pol) es + mv' (w.token pol) ≤ L)

theorem theorem_4 (hT3 : Theorem_3 w) (hCF_2 : CF_2 w) (hSL_1 : SL_1 w) (hSL_2 : SL_2 w)
    (hSL_3 : SL_3 w) (hSL_4 : SL_4 w) (hSL_5 : SL_5 w) (hSL_11 : SL_11 w) (hE_2_8 : E_2_8 w) :
    Theorem_4 w := by
  intro i sg pol hrole htok hhas s₀ p S c mv s₁ hreach hstep hcharged hnew
  have hfirst := first_charge w hSL_1 hSL_5 hE_2_8 s₀ p S c i mv s₁ pol hstep hcharged hnew
  refine ⟨?_, ?_⟩
  · intro L hL
    have hb := hSL_1.bound s₀ p S c i mv s₁ pol L hstep hcharged hL
    omega
  · intro es s₂ p' S' c' mv' s₃ L hwin hstep' hcalm hcharged' hL
    have hone := spend_step w hT3 hCF_2 hSL_1 hSL_2 hSL_3 hSL_4 hSL_5 hSL_11 hE_2_8 i sg pol
      hrole htok hhas
    have hreach₁ := Reach.step hreach hstep
    have hacc := window_total w hone hwin hreach₁
    have hlast := hone s₂ _ s₃ (window_reach w hwin hreach₁) hstep' hcalm
    have hb := hSL_1.bound s₂ p' S' c' i mv' s₃ pol L hstep' hcharged' hL
    simp [gain] at hlast
    omega

end SmartAccountSpec
