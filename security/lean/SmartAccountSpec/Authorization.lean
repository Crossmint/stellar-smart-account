/-
Section 3 of `security/invariants.md`: Theorem 2.

The model has one account and one proof form. Thus it has no formula for AU-5, AU-11, ID-4,
E-2 and E-9.
-/
import SmartAccountSpec.Model

namespace SmartAccountSpec

/-- Different members with valid keys give the same number of different keys, when no key is
two times in the multisig. -/
theorem distinct_keys {α β : Type} (f : α → Option β) (P : β → Prop)
    (inj : ∀ a a' b, f a = some b → f a' = some b → a = a') :
    ∀ ms : List α, ms.Nodup → (∀ m ∈ ms, ∃ b, f m = some b ∧ P b) →
      ∃ bs : List β, bs.Nodup ∧ bs.length = ms.length ∧
        ∀ b ∈ bs, (∃ m ∈ ms, f m = some b) ∧ P b := by
  intro ms
  induction ms with
  | nil =>
    intro _ _
    exact ⟨[], List.nodup_nil, rfl, by intro b hb; cases hb⟩
  | cons a ms ih =>
    intro hnd h
    have hcons := List.nodup_cons.mp hnd
    obtain ⟨bs, hbs, hlen, hall⟩ :=
      ih hcons.2 (fun m hm => h m (List.mem_cons.mpr (Or.inr hm)))
    obtain ⟨b, hfa, hPb⟩ := h a (List.mem_cons.mpr (Or.inl rfl))
    refine ⟨b :: bs, List.nodup_cons.mpr ⟨?_, hbs⟩, by simp [hlen], ?_⟩
    · intro hb
      obtain ⟨⟨m, hm, hfm⟩, _⟩ := hall b hb
      have hma : m = a := inj m a b hfm hfa
      exact hcons.1 (hma ▸ hm)
    · intro b' hb'
      cases List.mem_cons.mp hb' with
      | inl heq =>
        subst heq
        exact ⟨⟨a, List.mem_cons.mpr (Or.inl rfl), hfa⟩, hPb⟩
      | inr hmem =>
        obtain ⟨⟨m, hm, hfm⟩, hP⟩ := hall b' hmem
        exact ⟨⟨m, List.mem_cons.mpr (Or.inr hm), hfm⟩, hP⟩

variable {State Signer Key PubKey Member Payload Nonce Ctxs Token Policy Record : Type}
variable (w : World State Signer Key PubKey Member Payload Nonce Ctxs Token Policy Record)

/-- The cases of AU-1 for a signer with one key. -/
def AU_1 : Prop :=
  ∀ s p S c sel mv s', w.step s (.auth p S c sel mv) s' →
    ∀ k ∈ S, ∀ sg pk, w.config s k = some sg → w.singleKey sg = some pk → w.verifies pk p

def AU_2 : Prop :=
  ∀ s p S c sel mv s', w.step s (.auth p S c sel mv) s' →
    S ≠ [] ∧ ∀ k ∈ S, ∃ sg, w.config s k = some sg

def AU_3 : Prop :=
  ∀ s, Reach w s → ∀ k sg, w.config s k = some sg →
    ∀ m m' pk, w.member sg m = some pk → w.member sg m' = some pk → m = m'

def AU_4 : Prop :=
  ∀ s p S c sel mv s', w.step s (.auth p S c sel mv) s' →
    ∀ k ∈ S, ∀ sg, w.config s k = some sg → w.singleKey sg = none →
      ∃ ms : List Member, ms.Nodup ∧ w.threshold sg ≤ ms.length ∧ 1 ≤ w.threshold sg ∧
        ∀ m ∈ ms, ∃ pk, w.member sg m = some pk ∧ w.verifies pk p

def AU_6 : Prop :=
  ∀ s p S c sel mv s', w.step s (.auth p S c sel mv) s' → ∀ k ∈ S, ¬ w.expired s k

structure AU_7 : Prop where
  admin : ∀ s k c, w.permits s k c → w.selfCall c →
    ∃ sg, w.config s k = some sg ∧ w.role sg = .admin
  /-- Each configuration change is a self-call. -/
  selfCall : ∀ c, w.changes c ≠ [] → w.selfCall c
  management : ∀ s s', ¬ w.step s (.direct .management) s'
  read : ∀ s s', w.step s (.direct .read) s' → SameStorage w s s'

def AU_8 : Prop :=
  ∀ s p S c sel mv s', w.step s (.auth p S c sel mv) s' → sel ∈ S ∧ w.permits s sel c

def AU_9 : Prop :=
  ∀ s p S c sel mv s₁ es s₂ S' c' sel' mv' s₃, w.step s (.auth p S c sel mv) s₁ →
    Run w s₁ es s₂ → ¬ w.step s₂ (.auth p S' c' sel' mv') s₃

structure E_1 : Prop where
  once : ∀ s p S c sel mv s', w.step s (.auth p S c sel mv) s' →
    ¬ w.used s (w.nonce p) ∧ w.used s' (w.nonce p)
  kept : ∀ s e s' n, w.step s e s' → w.used s n → w.used s' n

def E_3 : Prop := ∀ pk p, w.verifies pk p → w.signed pk p

def E_17 : Prop := ∀ pk p, w.signed pk p → w.gave pk p

/-- The signer gave an approval of the payload. For a multisig, `threshold` or more holders
of different member keys gave it. -/
def Gave (sg : Signer) (p : Payload) : Prop :=
  (∃ pk, w.singleKey sg = some pk ∧ w.gave pk p) ∨
  (w.singleKey sg = none ∧ 1 ≤ w.threshold sg ∧
    ∃ pks : List PubKey, pks.Nodup ∧ w.threshold sg ≤ pks.length ∧
      ∀ pk ∈ pks, (∃ m, w.member sg m = some pk) ∧ w.gave pk p)

theorem used_run (hE_1 : E_1 w) :
    ∀ {s es s'}, Run w s es s' → ∀ n, w.used s n → w.used s' n := by
  intro s es s' hrun
  induction hrun with
  | nil s => intro n h; exact h
  | cons hstep _ ih => intro n h; exact ih n (hE_1.kept _ _ _ n hstep h)

theorem au_9 (hE_1 : E_1 w) : AU_9 w := by
  intro s p S c sel mv s₁ es s₂ S' c' sel' mv' s₃ h1 hrun h2
  exact (hE_1.once _ _ _ _ _ _ _ h2).1 (used_run w hE_1 hrun _ (hE_1.once _ _ _ _ _ _ _ h1).2)

def Theorem_2 : Prop :=
  ∀ s p S c sel mv s', Reach w s → w.step s (.auth p S c sel mv) s' →
    (∀ k ∈ S, ∃ sg, w.config s k = some sg ∧ ¬ w.expired s k ∧ Gave w sg p) ∧
    (sel ∈ S ∧ w.permits s sel c) ∧
    (∀ es s₂ S' c' sel' mv' s₃, Run w s' es s₂ → ¬ w.step s₂ (.auth p S' c' sel' mv') s₃)

theorem theorem_2 (hAU_1 : AU_1 w) (hAU_2 : AU_2 w) (hAU_3 : AU_3 w) (hAU_4 : AU_4 w)
    (hAU_6 : AU_6 w) (hAU_8 : AU_8 w) (hAU_9 : AU_9 w) (hE_3 : E_3 w) (hE_17 : E_17 w) :
    Theorem_2 w := by
  intro s p S c sel mv s' hreach hstep
  refine ⟨?_, hAU_8 s p S c sel mv s' hstep, ?_⟩
  · intro k hk
    obtain ⟨sg, hsg⟩ := (hAU_2 s p S c sel mv s' hstep).2 k hk
    refine ⟨sg, hsg, hAU_6 s p S c sel mv s' hstep k hk, ?_⟩
    cases hsk : w.singleKey sg with
    | some pk =>
      exact Or.inl ⟨pk, hsk,
        hE_17 pk p (hE_3 pk p (hAU_1 s p S c sel mv s' hstep k hk sg pk hsg hsk))⟩
    | none =>
      obtain ⟨ms, hnd, hlen, hone, hall⟩ := hAU_4 s p S c sel mv s' hstep k hk sg hsg hsk
      obtain ⟨pks, hpk, hl, hp⟩ := distinct_keys (w.member sg) (fun pk => w.gave pk p)
        (fun m m' pk h h' => hAU_3 s hreach k sg hsg m m' pk h h') ms hnd
        (fun m hm => by
          obtain ⟨pk, hmem, hv⟩ := hall m hm
          exact ⟨pk, hmem, hE_17 pk p (hE_3 pk p hv)⟩)
      refine Or.inr ⟨hsk, hone, pks, hpk, by omega, ?_⟩
      intro pk hpkm
      obtain ⟨⟨m, _, hm⟩, hg⟩ := hp pk hpkm
      exact ⟨⟨m, hm⟩, hg⟩
  · intro es s₂ S' c' sel' mv' s₃ hrun
    exact hAU_9 s p S c sel mv s' es s₂ S' c' sel' mv' s₃ hstep hrun

/-- With AU-7: the signer that the account selects for a self-call is an Admin. -/
theorem self_call_needs_admin (hAU_7 : AU_7 w) (hAU_8 : AU_8 w) :
    ∀ s p S c sel mv s', w.step s (.auth p S c sel mv) s' → w.selfCall c →
      ∃ sg, w.config s sel = some sg ∧ w.role sg = .admin := by
  intro s p S c sel mv s' hstep hself
  exact hAU_7.admin s sel c (hAU_8 s p S c sel mv s' hstep).2 hself

end SmartAccountSpec
