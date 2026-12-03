/-
The model for `security/invariants.md`.

A `World` gives the undefined terms of the document for one account `A` that runs one
revision. Each invariant and each assumption is a `Prop` about a `World`, and its name is its
ID in the document. Each theorem takes the items that its proof uses as hypotheses, so the
build fails when these items are not sufficient.
-/
namespace SmartAccountSpec

/-- `unrestricted` is the Standard role with no policies. `limited` is the Standard role with
one or more policies. -/
inductive Role where
  | admin
  | unrestricted
  | limited

/-- A self-call that changes the configuration. -/
inductive Change (Signer Key : Type) where
  | add (signer : Signer)
  | update (signer : Signer)
  | revoke (key : Key)

/-- A call of an entry point that no authorization of the account covers. -/
inductive Direct where
  /-- `add_signer`, `update_signer`, `revoke_signer`, the plugin calls, `upgrade`, `migrate`. -/
  | management
  /-- `get_signer`, `has_signer`, `is_plugin_installed`, `is_deployed`. -/
  | read
  /-- `__constructor`, `__check_auth`. -/
  | reserved
  /-- An entry point that AU-7 does not list. -/
  | unlisted

/-- One event in the life of the account. -/
inductive Event (Key Payload Ctxs Token : Type) where
  /-- A successful authorization. The host ran `__check_auth` for `payload` and `ctxs`, the
  account counted the approvals of `signing` and selected `selected`, and the transaction
  succeeded. `moved` is the amount of each token that the covered calls took out of `A`. -/
  | auth (payload : Payload) (signing : List Key) (ctxs : Ctxs) (selected : Key)
      (moved : Token → Int)
  | direct (entry : Direct)
  /-- A call that fails. -/
  | failed
  /-- Time passes. Entries are archived and restored. -/
  | time
  /-- The code of a different contract runs. -/
  | foreign

structure World (State Signer Key PubKey Member Payload Nonce Ctxs Token Policy Record : Type)
    where
  /-- The state immediately after the constructor. -/
  genesis : State → Prop
  step : State → Event Key Payload Ctxs Token → State → Prop
  /-- The configuration. -/
  config : State → Key → Option Signer
  keyOf : Signer → Key
  role : Signer → Role
  expired : State → Key → Prop
  /-- The public key of a signer that is not a multisig. -/
  singleKey : Signer → Option PubKey
  member : Signer → Member → Option PubKey
  threshold : Signer → Nat
  /-- A proof of this key for this payload passes the check of the host. -/
  verifies : PubKey → Payload → Prop
  /-- The private key of this public key signed the payload. -/
  signed : PubKey → Payload → Prop
  /-- The registered signer that has this key gave an approval of the payload. -/
  gave : PubKey → Payload → Prop
  nonce : Payload → Nonce
  used : State → Nonce → Prop
  permits : State → Key → Ctxs → Prop
  selfCall : Ctxs → Prop
  /-- The configuration changes of a context list, in their order. -/
  changes : Ctxs → List (Change Signer Key)
  /-- The context list has an `upgrade` or a `migrate`. -/
  revision : Ctxs → Prop
  /-- The account keeps a part of its state in temporary storage. -/
  temporary : Prop
  /-- Each policy of the signer is a token policy. -/
  tokenOnly : Signer → Prop
  has : Signer → Policy → Prop
  /-- The policy that permits the list and gets the charge. -/
  charged : State → Key → Ctxs → Option Policy
  token : Policy → Token
  live : State → Policy → Prop
  limit : State → Key → Policy → Option Int
  record : Policy → Record
  spent : State → Key → Record → Int
  /-- A charge at this state starts a new window. -/
  newWindow : State → Key → Policy → Prop
  /-- The amounts of the `transfer` contexts on a token. -/
  amounts : Ctxs → Token → List Int

variable {State Signer Key PubKey Member Payload Nonce Ctxs Token Policy Record : Type}
variable (w : World State Signer Key PubKey Member Payload Nonce Ctxs Token Policy Record)

inductive Run : State → List (Event Key Payload Ctxs Token) → State → Prop where
  | nil (s : State) : Run s [] s
  | cons {s s₁ s₂ : State} {e : Event Key Payload Ctxs Token}
      {es : List (Event Key Payload Ctxs Token)} :
      w.step s e s₁ → Run s₁ es s₂ → Run s (e :: es) s₂

inductive Reach : State → Prop where
  | genesis {s : State} : w.genesis s → Reach s
  | step {s s' : State} {e : Event Key Payload Ctxs Token} : Reach s → w.step s e s' → Reach s'

/-- The configuration and the spend records are the same in the two states. -/
def SameStorage (s s' : State) : Prop :=
  w.config s' = w.config s ∧ w.spent s' = w.spent s

/-- The event does not change the revision of the account. -/
def oneRevision : Event Key Payload Ctxs Token → Prop
  | .auth _ _ c _ _ => ¬ w.revision c
  | _ => True

end SmartAccountSpec
