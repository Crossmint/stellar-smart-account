/-
Section 2 of `security/invariants.md`: Theorem 1, first two sentences.

The third sentence is ID-4 itself. This file does not derive ID-4.
-/
namespace SmartAccountSpec

structure Deploy (Deployer Salt Wasm Args Addr Config : Type) where
  factory : Deployer
  /-- The address that the host gives to a deployer and a salt. -/
  address : Deployer → Salt → Addr
  /-- The salt that the factory derives. -/
  derive : Salt → Wasm → Args → Salt
  /-- A deployment that succeeds. -/
  deployed : Deployer → Salt → Wasm → Args → Addr → Prop
  /-- The constructor ran at this address with this code and these arguments, and it made
  this first configuration. -/
  genesis : Addr → Wasm → Args → Config → Prop
  configOf : Args → Config

variable {Deployer Salt Wasm Args Addr Config : Type}
variable (d : Deploy Deployer Salt Wasm Args Addr Config)

/-- E-3 for the derived salt: no two inputs give one salt. -/
def E_3_salt : Prop :=
  ∀ s w a s' w' a', d.derive s w a = d.derive s' w' a' → s = s' ∧ w = w' ∧ a = a'

structure E_14 : Prop where
  derived : ∀ dep s w a ad, d.deployed dep s w a ad → ad = d.address dep s
  onlyDeployer : ∀ dep s dep' s', d.address dep s = d.address dep' s' → dep = dep' ∧ s = s'

structure ID_1 : Prop where
  commits : ∀ s w a s' w' a',
    d.address d.factory (d.derive s w a) = d.address d.factory (d.derive s' w' a') →
      w = w' ∧ a = a'
  onlyFactory : ∀ dep s w a s₀ w₀ a₀,
    d.deployed dep s w a (d.address d.factory (d.derive s₀ w₀ a₀)) → dep = d.factory

/-- The constructor runs only in a deployment. -/
def ID_2 : Prop :=
  ∀ ad w a cfg, d.genesis ad w a cfg → ∃ dep s, d.deployed dep s w a ad

def ID_6 : Prop :=
  ∀ s w a ad, d.deployed d.factory s w a ad → ∃ s₀, ad = d.address d.factory (d.derive s₀ w a)

def ID_7 : Prop :=
  ∀ ad w a cfg, d.genesis ad w a cfg → cfg = d.configOf a

theorem id_1 (hE_3 : E_3_salt d) (hE_14 : E_14 d) : ID_1 d where
  commits := by
    intro s w a s' w' a' h
    exact (hE_3 s w a s' w' a' (hE_14.onlyDeployer _ _ _ _ h).2).2
  onlyFactory := by
    intro dep s w a s₀ w₀ a₀ h
    exact (hE_14.onlyDeployer _ _ _ _ (hE_14.derived dep s w a _ h)).1.symm

/-- The address that the factory gives for a salt, a code and arguments commits to that code
and to the first configuration of those arguments, for each party and at each time. -/
def Theorem_1 : Prop :=
  ∀ s₀ w₀ a₀ w a cfg,
    d.genesis (d.address d.factory (d.derive s₀ w₀ a₀)) w a cfg → w = w₀ ∧ cfg = d.configOf a₀

theorem theorem_1 (hID_1 : ID_1 d) (hID_2 : ID_2 d) (hID_6 : ID_6 d) (hID_7 : ID_7 d) :
    Theorem_1 d := by
  intro s₀ w₀ a₀ w a cfg hgen
  obtain ⟨dep, s, hdep⟩ := hID_2 _ w a cfg hgen
  have hfac : dep = d.factory := hID_1.onlyFactory dep s w a s₀ w₀ a₀ hdep
  subst hfac
  obtain ⟨s₁, hs₁⟩ := hID_6 s w a _ hdep
  obtain ⟨hw, ha⟩ := hID_1.commits s₀ w₀ a₀ s₁ w a hs₁
  exact ⟨hw.symm, by rw [hID_7 _ w a cfg hgen, ha]⟩

end SmartAccountSpec
