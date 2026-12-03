/-
Section 7 of `security/invariants.md`: Theorems 7 and 8.

One `Upgrade` is one upgrade from the revision `r` to the revision `r′`. `authority` is the
authority that sections 2 to 6 give to a signer value with its spend records. A payload binds
its calls in each revision (E-1), so the model has no formula for UP-6. UP-5 is a part of
`Sound'`: `r′` gives no authority that `authority` does not give.
-/
namespace SmartAccountSpec.Up

/-- The value of a signer: its identity (keys and role) and its limits (policies with their
parameters, and expiration). -/
structure SignerValue (Ident Limits : Type) where
  ident : Ident
  limits : Limits

structure Upgrade (State Key Ident Limits Record Assets Nonce Ctxs : Type) where
  /-- The `upgrade` call, from the state before it to the state after it. -/
  upgrade : State → State → Prop
  /-- The `migrate` call. -/
  migrate : State → State → Prop
  pending : State → Prop
  /-- The signer that `r` reads under a key. -/
  read : State → Key → Option (SignerValue Ident Limits)
  /-- The signer that `r′` reads under a key. -/
  read' : State → Key → Option (SignerValue Ident Limits)
  spent : State → Key → Record → Int
  spent' : State → Key → Record → Int
  assets : State → Assets
  used : State → Nonce → Prop
  /-- The account is initialized, and the Admin count is the number of Admins that the
  revision reads. -/
  control : State → Prop
  control' : State → Prop
  /-- An Admin of the account authorizes the call that starts in this state. -/
  byAdmin : State → Prop
  permits : State → Key → Ctxs → Prop
  permits' : State → Key → Ctxs → Prop
  authority : Option (SignerValue Ident Limits) → (Record → Int) → Ctxs → Prop
  /-- An Admin changed this signer after the `upgrade` call. -/
  changedByAdmin : State → Key → Prop

/-- A signer value is its identity and its limits. -/
theorem value_ext {Ident Limits : Type} {a b : Option (SignerValue Ident Limits)}
    (h1 : a.map (·.ident) = b.map (·.ident)) (h2 : a.map (·.limits) = b.map (·.limits)) :
    a = b := by
  cases a with
  | none =>
    cases b with
    | none => rfl
    | some y => simp at h1
  | some x =>
    cases b with
    | none => simp at h1
    | some y =>
      simp at h1 h2
      cases x
      cases y
      simp_all

variable {State Key Ident Limits Record Assets Nonce Ctxs : Type}
variable (u : Upgrade State Key Ident Limits Record Assets Nonce Ctxs)

structure UP_1 : Prop where
  upgrade : ∀ s s', u.upgrade s s' →
    ∀ k, (u.read s' k).map (·.ident) = (u.read s k).map (·.ident)
  migrate : ∀ s s', u.migrate s s' →
    ∀ k, (u.read' s' k).map (·.ident) = (u.read s k).map (·.ident)

structure UP_2 : Prop where
  upgrade : ∀ s s', u.upgrade s s' →
    ∀ k, (u.read s' k).map (·.limits) = (u.read s k).map (·.limits)
  migrate : ∀ s s', u.migrate s s' →
    ∀ k, (u.read' s' k).map (·.limits) = (u.read s k).map (·.limits)

structure UP_3 : Prop where
  upgrade : ∀ s s', u.upgrade s s' → u.spent s' = u.spent s
  migrate : ∀ s s', u.migrate s s' → u.spent' s' = u.spent s

structure UP_4 : Prop where
  upgrade : ∀ s s', u.upgrade s s' → u.assets s' = u.assets s
  migrate : ∀ s s', u.migrate s s' → u.assets s' = u.assets s

structure UP_7 : Prop where
  upgrade : ∀ s s', u.upgrade s s' → u.byAdmin s
  migrate : ∀ s s', u.migrate s s' → u.byAdmin s

def UP_9 : Prop := ∀ s, u.pending s → ∃ s', u.migrate s s'

def UP_10 : Prop :=
  ∀ s₀ s k c, u.pending s → u.permits' s k c →
    u.permits s₀ k c ∨ u.changedByAdmin s k

structure UP_12 : Prop where
  upgrade : ∀ s s', u.upgrade s s' → u.control s → u.control s'
  migrate : ∀ s s', u.migrate s s' → u.control s → u.control' s'

/-- E-1: each of the two calls uses one nonce, and no nonce leaves. -/
structure E_1 : Prop where
  upgrade : ∀ s s', u.upgrade s s' → ∃ n, ∀ m, u.used s' m ↔ u.used s m ∨ m = n
  migrate : ∀ s s', u.migrate s s' → ∃ n, ∀ m, u.used s' m ↔ u.used s m ∨ m = n

def Theorem_7 : Prop :=
  (∀ s s', u.upgrade s s' →
    u.read s' = u.read s ∧ u.spent s' = u.spent s ∧ u.assets s' = u.assets s ∧
      (u.control s → u.control s') ∧ ∃ n, ∀ m, u.used s' m ↔ u.used s m ∨ m = n) ∧
  (∀ s s', u.migrate s s' →
    u.read' s' = u.read s ∧ u.spent' s' = u.spent s ∧ u.assets s' = u.assets s ∧
      (u.control s → u.control' s') ∧ ∃ n, ∀ m, u.used s' m ↔ u.used s m ∨ m = n)

theorem theorem_7 (hUP_1 : UP_1 u) (hUP_2 : UP_2 u) (hUP_3 : UP_3 u) (hUP_4 : UP_4 u)
    (hUP_12 : UP_12 u) (hE_1 : E_1 u) : Theorem_7 u := by
  refine ⟨?_, ?_⟩
  · intro s s' h
    exact ⟨funext fun k => value_ext (hUP_1.upgrade s s' h k) (hUP_2.upgrade s s' h k),
      hUP_3.upgrade s s' h, hUP_4.upgrade s s' h, hUP_12.upgrade s s' h, hE_1.upgrade s s' h⟩
  · intro s s' h
    exact ⟨funext fun k => value_ext (hUP_1.migrate s s' h k) (hUP_2.migrate s s' h k),
      hUP_3.migrate s s' h, hUP_4.migrate s s' h, hUP_12.migrate s s' h, hE_1.migrate s s' h⟩

/-- Theorems 2 to 5 for `r`: it permits only what the document gives. -/
def Sound : Prop :=
  ∀ s k c, u.permits s k c → u.authority (u.read s k) (u.spent s k) c

/-- Theorem 6 for `r`: it permits each list that the document gives. -/
def Complete : Prop :=
  ∀ s k c, u.authority (u.read s k) (u.spent s k) c → u.permits s k c

/-- Theorems 2 to 5 for `r′`, with UP-5. -/
def Sound' : Prop :=
  ∀ s k c, u.permits' s k c → u.authority (u.read' s k) (u.spent' s k) c

/-- Theorem 6 for `r′`. -/
def Complete' : Prop :=
  ∀ s k c, u.authority (u.read' s k) (u.spent' s k) c → u.permits' s k c

def Theorem_8 : Prop :=
  -- Only an Admin starts or completes an upgrade.
  ((∀ s s', u.upgrade s s' → u.byAdmin s) ∧ (∀ s s', u.migrate s s' → u.byAdmin s)) ∧
  -- A pending migration can be completed.
  (∀ s, u.pending s → ∃ s', u.migrate s s') ∧
  -- After the migration, each signer has the authority that it had before.
  (∀ s s', u.migrate s s' → ∀ k c, u.permits' s' k c ↔ u.permits s k c) ∧
  -- While a migration is pending, the upgrade makes nothing permitted.
  (∀ s₀ s k c, u.pending s → u.permits' s k c → u.permits s₀ k c ∨ u.changedByAdmin s k)

theorem theorem_8 (hT7 : Theorem_7 u) (hSound : Sound u) (hComplete : Complete u)
    (hSound' : Sound' u) (hComplete' : Complete' u) (hUP_7 : UP_7 u) (hUP_9 : UP_9 u)
    (hUP_10 : UP_10 u) : Theorem_8 u := by
  refine ⟨⟨hUP_7.upgrade, hUP_7.migrate⟩, hUP_9, ?_, hUP_10⟩
  intro s s' h k c
  obtain ⟨hread, hspent, _⟩ := hT7.2 s s' h
  constructor
  · intro hp
    have ha := hSound' s' k c hp
    rw [hread, hspent] at ha
    exact hComplete s k c ha
  · intro hp
    have ha := hSound s k c hp
    rw [← hread, ← hspent] at ha
    exact hComplete' s' k c ha

end SmartAccountSpec.Up
