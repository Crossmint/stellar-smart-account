use crate::auth::core::authorizer::Authorizer;
use crate::auth::permissions::PolicyCallback;
use crate::auth::proof::SignatureProofs;
use crate::auth::signers::SignatureVerifier;
use crate::config::{
    ADMIN_COUNT_KEY, CONTRACT_VERSION_KEY, CURRENT_CONTRACT_VERSION, INSTANCE_EXTEND_TO,
    INSTANCE_TTL_THRESHOLD, MAX_MULTISIG_KEY_BYTES, MAX_MULTISIG_MEMBERS, MAX_PLUGINS,
    PERSISTENT_EXTEND_TO, PERSISTENT_TTL_THRESHOLD, PLUGINS_KEY,
};
use crate::error::Error;
use crate::events::{
    PluginInstalledEvent, PluginUninstallFailedEvent, PluginUninstalledEvent, SignerAddedEvent,
    SignerRevokedEvent, SignerUpdatedEvent, SignersRetiredEvent, UpgradeCompletedEvent,
    UpgradeStartedEvent,
};
use crate::handle_nested_result_failure;
use crate::migration::{run_migration, MigrationData};
use crate::pause::{ActivePause, PauseLink};
use crate::plugin::SmartAccountPluginClient;
use crate::stored_signer::SignerSet;
use initializable::{only_not_initialized, Initializable};
use smart_account_interfaces::SmartAccountError;
pub use smart_account_interfaces::SmartAccountInterface;
use smart_account_interfaces::{
    MultisigMember, MultisigSigner, PauseConfig, PermissionedOp, Signer, SignerKey, SignerPolicy,
    SignerRole,
};
use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contractimpl,
    crypto::Hash,
    map, panic_with_error, Address, BytesN, ContractExecutable, Env, IntoVal, Map, Symbol, Val,
    Vec,
};
use storage::Storage;
use upgradeable::{
    SmartAccountUpgradeableAuth, SmartAccountUpgradeableMigratable,
    SmartAccountUpgradeableMigratableInternal,
};

/// SmartAccount is a multi-signature account contract that provides enhanced security
/// through role-based access control, policy-based authorization, and an extensible plugin system.
///
/// The account supports different signers with different signer roles (Admin, Standard) with customizable
/// policies for fine-grained permission management. It also supports external policy delegation and plugin architecture
#[contract]
pub struct SmartAccount;

// Implements upgrade and migrate via the SmartAccountUpgradeableMigratable trait
// from the `upgradeable` crate. This provides the standard two-phase upgrade flow:
// upgrade() swaps WASM + sets MIGRATING flag, migrate() runs data migration + clears flag.
//
// SmartAccountUpgradeableAuth provides the authorization check.
// SmartAccountUpgradeableMigratableInternal provides the migration callback.
// SmartAccountUpgradeableMigratable ties them together with the public entry points.
impl SmartAccountUpgradeableAuth for SmartAccount {
    fn _require_auth_upgrade(e: &Env) {
        e.current_contract_address().require_auth();
    }
}

impl SmartAccountUpgradeableMigratableInternal for SmartAccount {
    type MigrationData = MigrationData;

    fn _migrate(e: &Env, migration_data: &Self::MigrationData) {
        run_migration(e, migration_data);
    }
}

#[contractimpl]
impl SmartAccountUpgradeableMigratable for SmartAccount {
    fn upgrade(e: &Env, new_wasm_hash: BytesN<32>) {
        Self::_require_auth_upgrade(e);
        Self::start_upgrade(e, new_wasm_hash);
    }

    fn migrate(e: &Env, migration_data: MigrationData) {
        Self::_require_auth_upgrade(e);
        upgradeable::ensure_can_complete_migration(e);
        Self::_migrate(e, &migration_data);
        upgradeable::complete_migration(e);
        UpgradeCompletedEvent {
            contract: e.current_contract_address(),
        }
        .publish(e);
    }
}

// Implements Initializable trait to allow the contract to be initialized.
// that allows the deployer to set the initial signer configuration without
// an explicit authorization for those signers
impl Initializable for SmartAccount {}

impl SmartAccount {
    /// Only requires authorization if the contract is already initialized.
    pub fn require_auth_if_initialized(env: &Env) {
        if Self::is_initialized(env) {
            env.current_contract_address().require_auth();
        }
    }
}

// ============================================================================
// SmartAccountInterface implementation
// ============================================================================

/// Implementation of the SmartAccountInterface trait that defines the public interface
/// for all administrative operations on the smart account.
#[contractimpl]
impl SmartAccountInterface for SmartAccount {
    fn __constructor(
        env: Env,
        signers: Vec<Signer>,
        plugins: Vec<Address>,
        pause_config: Option<PauseConfig>,
    ) {
        only_not_initialized!(&env);
        Self::extend_instance_ttl(&env);

        Self::install_signers(&env, &signers).unwrap_or_else(|e| panic_with_error!(env, e));

        // Initialize plugins storage
        let storage = Storage::instance();
        storage
            .store::<Symbol, Map<Address, ()>>(&env, &PLUGINS_KEY, &map![&env])
            .unwrap();
        // Install plugins
        for plugin in plugins {
            SmartAccount::install_plugin(&env, plugin)
                .unwrap_or_else(|e| panic_with_error!(env, e));
        }

        if let Some(config) = pause_config {
            PauseLink::establish(&env, config).unwrap_or_else(|e| panic_with_error!(env, e));
        }

        // Set the contract version so future migrations know the starting point
        env.storage()
            .instance()
            .set(&CONTRACT_VERSION_KEY, &CURRENT_CONTRACT_VERSION);

        // Initialize the contract
        SmartAccount::initialize(&env).unwrap_or_else(|e| panic_with_error!(env, e));
    }

    fn add_signer(env: &Env, signer: Signer) -> Result<(), SmartAccountError> {
        Self::require_auth_if_initialized(env);
        Self::enroll_signer(env, signer)
    }

    fn update_signer(env: &Env, signer: Signer) -> Result<(), SmartAccountError> {
        Self::require_auth_if_initialized(env);

        if let Signer::Multisig(ref multisig, _) = signer {
            Self::validate_multisig(env, multisig)?;
        }
        signer.validate_public_key()?;
        Self::validate_signer_expiration(env, &signer)?;

        // Validate: Some(empty_vec) is not allowed — use None for no policies
        if let SignerRole::Standard(Some(ref policies), _) = signer.role() {
            if policies.is_empty() {
                return Err(SmartAccountError::InvalidPolicy);
            }
            Self::validate_unique_policy_identities(env, policies)?;
        }

        let key = signer.clone().into();
        let old_signer = SignerSet::get(env, &key)?.ok_or(SmartAccountError::SignerNotFound)?;

        // Handle role transitions: admin count and policy lifecycle callbacks
        Self::handle_role_transition(env, &key, &old_signer.role(), &signer.role())?;

        SignerSet::replace(env, &signer)?;
        SignerUpdatedEvent::from(signer).publish(env);

        Ok(())
    }

    fn revoke_signer(env: &Env, signer_key: SignerKey) -> Result<(), SmartAccountError> {
        Self::require_auth_if_initialized(env);

        let signer_to_revoke =
            SignerSet::get(env, &signer_key)?.ok_or(SmartAccountError::SignerNotFound)?;

        if signer_to_revoke.role() == SignerRole::Admin {
            return Err(SmartAccountError::CannotRevokeAdminSigner);
        }

        SignerSet::remove(env, &signer_key)?;
        // Deactivate policies if this is a Standard signer
        if let SignerRole::Standard(policies, _) = signer_to_revoke.role() {
            Self::deactivate_policies(env, &signer_key, &policies)?;
        }
        SignerRevokedEvent::from(signer_to_revoke).publish(env);
        Ok(())
    }

    fn get_signer(env: &Env, signer_key: SignerKey) -> Result<Signer, SmartAccountError> {
        SignerSet::get(env, &signer_key)?.ok_or(SmartAccountError::SignerNotFound)
    }

    fn has_signer(env: &Env, signer_key: SignerKey) -> Result<bool, SmartAccountError> {
        Ok(SignerSet::contains(env, &signer_key))
    }

    fn install_plugin(env: &Env, plugin: Address) -> Result<(), SmartAccountError> {
        Self::require_auth_if_initialized(env);

        // Store the plugin in the storage
        let storage = Storage::instance();
        let mut existing_plugins = storage
            .get::<Symbol, Map<Address, ()>>(env, &PLUGINS_KEY)
            .unwrap();
        if existing_plugins.contains_key(plugin.clone()) {
            return Err(SmartAccountError::PluginAlreadyInstalled);
        }
        if existing_plugins.len() >= MAX_PLUGINS {
            return Err(SmartAccountError::MaxPluginsReached);
        }
        existing_plugins.set(plugin.clone(), ());
        storage.update::<Symbol, Map<Address, ()>>(env, &PLUGINS_KEY, &existing_plugins)?;

        // Call the plugin's on_install callback for initialization
        SmartAccountPluginClient::new(env, &plugin)
            .try_on_install(&env.current_contract_address())
            .map_err(|_| SmartAccountError::PluginInitializationFailed)?
            .map_err(|_| SmartAccountError::PluginInitializationFailed)?;

        PluginInstalledEvent { plugin }.publish(env);

        Ok(())
    }

    fn uninstall_plugin(env: &Env, plugin: Address) -> Result<(), SmartAccountError> {
        Self::require_auth_if_initialized(env);

        let storage = Storage::instance();
        let mut existing_plugins = storage
            .get::<Symbol, Map<Address, ()>>(env, &PLUGINS_KEY)
            .unwrap();

        if !existing_plugins.contains_key(plugin.clone()) {
            return Err(SmartAccountError::PluginNotFound);
        }
        existing_plugins.remove(plugin.clone());
        storage.update(env, &PLUGINS_KEY, &existing_plugins)?;

        // Counterwise to install, we don't want to fail if the plugin's on_uninstall fails,
        // as it would prevent an admin from uninstalling a potentially-malicious plugin.
        let res = SmartAccountPluginClient::new(env, &plugin)
            .try_on_uninstall(&env.current_contract_address());
        handle_nested_result_failure!(res, {
            PluginUninstallFailedEvent {
                plugin: plugin.clone(),
            }
            .publish(env);
        });

        PluginUninstalledEvent { plugin }.publish(env);

        Ok(())
    }

    fn is_plugin_installed(env: &Env, plugin: Address) -> bool {
        Storage::instance()
            .get::<Symbol, Map<Address, ()>>(env, &PLUGINS_KEY)
            .unwrap()
            .contains_key(plugin)
    }

    fn set_pause_config(env: &Env, config: PauseConfig) -> Result<(), SmartAccountError> {
        env.current_contract_address().require_auth();
        PauseLink::establish(env, config)
    }

    fn get_pause_config(env: &Env) -> Option<PauseConfig> {
        PauseLink::load(env).map(|link| link.config)
    }

    fn is_paused(env: &Env) -> Result<bool, SmartAccountError> {
        Ok(ActivePause::find(env)?.is_some())
    }

    fn execute_permissioned(env: &Env, op: PermissionedOp) -> Result<(), SmartAccountError> {
        env.current_contract_address().require_auth();
        let pause = ActivePause::find(env)?.ok_or(SmartAccountError::WalletNotPaused)?;
        match op {
            PermissionedOp::UpgradeTo(wasm_hash) => Self::start_upgrade(env, wasm_hash),
            PermissionedOp::ChangeSigners(signers) => {
                SignersRetiredEvent {
                    generation: SignerSet::retire(env),
                }
                .publish(env);
                Self::install_signers(env, &signers)?;
            }
        }
        pause.end(env)
    }
}

// ============================================================================
// Private helper methods for SmartAccount
// ============================================================================

impl SmartAccount {
    fn extend_instance_ttl(env: &Env) {
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_EXTEND_TO);
    }

    fn start_upgrade(env: &Env, new_wasm_hash: BytesN<32>) {
        upgradeable::ensure_no_pending_migration(env);
        upgradeable::enable_migration(env);
        UpgradeStartedEvent {
            contract: env.current_contract_address(),
        }
        .publish(env);
        env.deployer()
            .update_current_contract(ContractExecutable::Wasm(new_wasm_hash));
    }

    fn install_signers(env: &Env, signers: &Vec<Signer>) -> Result<(), SmartAccountError> {
        if !signers
            .iter()
            .any(|signer| signer.role() == SignerRole::Admin)
        {
            return Err(SmartAccountError::InsufficientPermissionsOnCreation);
        }
        env.storage().persistent().set(&ADMIN_COUNT_KEY, &0u32);
        for signer in signers.iter() {
            Self::enroll_signer(env, signer)?;
        }
        Ok(())
    }

    fn enroll_signer(env: &Env, signer: Signer) -> Result<(), SmartAccountError> {
        if let Signer::Multisig(ref multisig, _) = signer {
            Self::validate_multisig(env, multisig)?;
        }
        signer.validate_public_key()?;
        Self::validate_signer_expiration(env, &signer)?;

        // Validate: Some(empty_vec) is not allowed — use None for no policies
        if let SignerRole::Standard(Some(ref policies), _) = signer.role() {
            if policies.is_empty() {
                return Err(SmartAccountError::InvalidPolicy);
            }
            Self::validate_unique_policy_identities(env, policies)?;
        }

        SignerSet::insert(env, &signer)?;

        // Handle role-specific initialization
        match signer.role() {
            SignerRole::Standard(policies, _) => {
                Self::activate_policies(env, &signer.clone().into(), &policies)?;
            }
            SignerRole::Admin => {
                Self::increment_admin_count(env)?;
            }
        }
        SignerAddedEvent::from(signer).publish(env);

        Ok(())
    }

    /// Handles role transitions including admin count management and policy lifecycle callbacks
    fn handle_role_transition(
        env: &Env,
        signer_key: &SignerKey,
        old_role: &SignerRole,
        new_role: &SignerRole,
    ) -> Result<(), SmartAccountError> {
        match (old_role, new_role) {
            // Admin → Standard: decrease admin count, activate policies
            (SignerRole::Admin, SignerRole::Standard(policies, _)) => {
                Self::decrement_admin_count(env)?;
                Self::activate_policies(env, signer_key, policies)?;
            }
            // Standard → Admin: increase admin count, deactivate policies
            (SignerRole::Standard(policies, _), SignerRole::Admin) => {
                Self::increment_admin_count(env)?;
                Self::deactivate_policies(env, signer_key, policies)?;
            }
            // Standard → Standard: handle policy set changes
            (SignerRole::Standard(old_policies, _), SignerRole::Standard(new_policies, _)) => {
                Self::handle_policy_set_changes(env, signer_key, old_policies, new_policies)?;
            }
            // Admin → Admin: no changes needed
            (SignerRole::Admin, SignerRole::Admin) => {}
        }
        Ok(())
    }

    /// Decrements admin count with validation
    fn decrement_admin_count(env: &Env) -> Result<(), SmartAccountError> {
        let storage = Storage::persistent();
        let count = storage
            .get::<Symbol, u32>(env, &ADMIN_COUNT_KEY)
            .unwrap_or(0);

        if count <= 1 {
            return Err(SmartAccountError::CannotDowngradeLastAdmin);
        }

        let new_count = count
            .checked_sub(1)
            .ok_or(SmartAccountError::CannotDowngradeLastAdmin)?;
        storage.update::<Symbol, u32>(env, &ADMIN_COUNT_KEY, &new_count)?;
        env.storage().persistent().extend_ttl(
            &ADMIN_COUNT_KEY,
            PERSISTENT_TTL_THRESHOLD,
            PERSISTENT_EXTEND_TO,
        );
        Ok(())
    }

    /// Increments admin count with validation
    fn increment_admin_count(env: &Env) -> Result<(), SmartAccountError> {
        let storage = Storage::persistent();
        let count = storage
            .get::<Symbol, u32>(env, &ADMIN_COUNT_KEY)
            .unwrap_or(0);
        let new_count = count
            .checked_add(1)
            .ok_or(SmartAccountError::MaxSignersReached)?;
        storage.update::<Symbol, u32>(env, &ADMIN_COUNT_KEY, &new_count)?;
        env.storage().persistent().extend_ttl(
            &ADMIN_COUNT_KEY,
            PERSISTENT_TTL_THRESHOLD,
            PERSISTENT_EXTEND_TO,
        );
        Ok(())
    }

    /// Validates that a signer's expiration (if set) is in the future.
    fn validate_signer_expiration(env: &Env, signer: &Signer) -> Result<(), SmartAccountError> {
        if let SignerRole::Standard(_, expiration) = signer.role() {
            if expiration > 0 && expiration <= env.ledger().timestamp() {
                return Err(SmartAccountError::SignerExpired);
            }
        }
        Ok(())
    }

    /// Validates multisig signer configuration
    fn validate_multisig(env: &Env, multisig: &MultisigSigner) -> Result<(), SmartAccountError> {
        if multisig.members.is_empty() || multisig.threshold == 0 {
            return Err(SmartAccountError::MultisigInvalidThreshold);
        }
        if multisig.threshold > multisig.members.len() {
            return Err(SmartAccountError::MultisigInvalidThreshold);
        }
        if multisig.members.len() > MAX_MULTISIG_MEMBERS {
            return Err(SmartAccountError::MultisigTooLarge);
        }
        // Check for duplicate members by SignerKey and by P-256 public key
        let mut seen_keys: Map<SignerKey, bool> = Map::new(env);
        let mut seen_p256_public_keys: Map<BytesN<65>, bool> = Map::new(env);
        let mut key_bytes: u32 = 0;
        for member in multisig.members.iter() {
            let (p256_public_key, member_key_bytes) = match &member {
                MultisigMember::Ed25519(signer) => (None, signer.public_key.len()),
                MultisigMember::Secp256r1(signer) => {
                    (Some(signer.public_key.clone()), signer.public_key.len())
                }
                MultisigMember::Webauthn(signer) => (
                    Some(signer.public_key.clone()),
                    signer.public_key.len().saturating_add(signer.key_id.len()),
                ),
                MultisigMember::MlDsa65(signer) => (None, signer.public_key.len()),
                MultisigMember::MlDsa87(signer) => (None, signer.public_key.len()),
            };
            key_bytes = key_bytes.saturating_add(member_key_bytes);
            if key_bytes > MAX_MULTISIG_KEY_BYTES {
                return Err(SmartAccountError::MultisigTooLarge);
            }
            if let Some(public_key) = p256_public_key {
                if seen_p256_public_keys.contains_key(public_key.clone()) {
                    return Err(SmartAccountError::MultisigDuplicatedMember);
                }
                seen_p256_public_keys.set(public_key, true);
            }
            let key: SignerKey = member.into();
            if seen_keys.contains_key(key.clone()) {
                return Err(SmartAccountError::MultisigDuplicatedMember);
            }
            seen_keys.set(key, true);
        }
        Ok(())
    }

    fn validate_unique_policy_identities(
        env: &Env,
        policies: &Vec<SignerPolicy>,
    ) -> Result<(), SmartAccountError> {
        let mut seen: Map<Val, bool> = Map::new(env);
        for policy in policies.iter() {
            let identity = Self::policy_identity(env, &policy);
            if seen.contains_key(identity) {
                return Err(SmartAccountError::InvalidPolicy);
            }
            seen.set(identity, true);
        }
        Ok(())
    }

    /// Activates policies by calling their on_add callbacks
    fn activate_policies(
        env: &Env,
        signer_key: &SignerKey,
        policies: &Option<Vec<SignerPolicy>>,
    ) -> Result<(), SmartAccountError> {
        if let Some(policies) = policies {
            for policy in policies {
                policy.on_add(env, signer_key)?;
            }
        }
        Ok(())
    }

    /// Deactivates policies by calling their on_revoke callbacks
    fn deactivate_policies(
        env: &Env,
        signer_key: &SignerKey,
        policies: &Option<Vec<SignerPolicy>>,
    ) -> Result<(), SmartAccountError> {
        if let Some(policies) = policies {
            for policy in policies {
                policy.on_revoke(env, signer_key)?;
            }
        }
        Ok(())
    }

    /// Extracts a stable identity key from a policy for lifecycle comparison.
    /// Uses policy_id for TokenTransferPolicy and policy_address for
    /// ExternalPolicy, so that mutable fields (allowed_recipients,
    /// expiration, etc.) don't trigger a full revoke+add cycle that would
    /// reset spending trackers.
    fn policy_identity(env: &Env, policy: &SignerPolicy) -> Val {
        match policy {
            SignerPolicy::TokenTransferPolicy(p) => p.policy_id.into_val(env),
            SignerPolicy::ExternalPolicy(p) => p.policy_address.into_val(env),
        }
    }

    /// Handles changes to a policy set by calling appropriate callbacks.
    ///
    /// Policies are matched by identity (policy_id / policy_address), not by
    /// full structural equality. This means updating mutable fields like
    /// allowed_recipients preserves the spending tracker instead of resetting it.
    ///
    /// - Policies whose identity is only in old set: on_revoke() called (removed)
    /// - Policies whose identity is only in new set: on_add() called (added)
    /// - Policies whose identity is in both sets: no callbacks (updated in place)
    fn handle_policy_set_changes(
        env: &Env,
        signer_key: &SignerKey,
        old_policies: &Option<Vec<SignerPolicy>>,
        new_policies: &Option<Vec<SignerPolicy>>,
    ) -> Result<(), SmartAccountError> {
        let empty = Vec::new(env);
        let old = old_policies.as_ref().unwrap_or(&empty);
        let new = new_policies.as_ref().unwrap_or(&empty);

        // Early exit optimizations
        if old.is_empty() && new.is_empty() {
            return Ok(());
        }

        if old.is_empty() {
            for policy in new.iter() {
                policy.on_add(env, signer_key)?;
            }
            return Ok(());
        }

        if new.is_empty() {
            for policy in old.iter() {
                policy.on_revoke(env, signer_key)?;
            }
            return Ok(());
        }

        // Build a map of new policy identities → "needs on_add" flag
        let mut new_id_map: Map<Val, bool> = Map::new(env);
        for policy in new.iter() {
            new_id_map.set(Self::policy_identity(env, &policy), true);
        }

        // Process old policies: revoke those whose identity is absent from new set
        for old_policy in old.iter() {
            let id = Self::policy_identity(env, &old_policy);
            if new_id_map.contains_key(id) {
                // Identity exists in both sets — mark as not needing on_add
                new_id_map.set(id, false);
            } else {
                old_policy.on_revoke(env, signer_key)?;
            }
        }

        // Process new policies: add new ones, validate updated ones
        for policy in new.iter() {
            let id = Self::policy_identity(env, &policy);
            if new_id_map.get(id).unwrap_or(false) {
                policy.on_add(env, signer_key)?;
            } else {
                policy.on_update(env)?;
            }
        }

        Ok(())
    }
}

// ============================================================================
// IsDeployed implementation
// ============================================================================

/// Simple trait to allow an external contract to check if the smart account
/// is live
pub trait IsDeployed {
    fn is_deployed(env: &Env) -> bool;
}

#[contractimpl]
impl IsDeployed for SmartAccount {
    fn is_deployed(_env: &Env) -> bool {
        true
    }
}

// ============================================================================
// CustomAccountInterface implementation
// ============================================================================

/// Implementation of Soroban's CustomAccountInterface for smart account authorization.
///
/// This provides the custom authorization logic that the Soroban runtime uses
/// to verify whether operations are authorized by the account's signers.
#[contractimpl]
impl CustomAccountInterface for SmartAccount {
    /// The signature type used for authorization proofs.
    /// Contains a map of signer keys to their corresponding signature proofs.
    type Signature = SignatureProofs;
    type Error = Error;

    /// Custom authorization function invoked by the Soroban runtime.
    ///
    /// This function implements the account's authorization logic with optimizations for Stellar costs:
    /// 1. Verifies that all provided signatures are cryptographically valid
    /// 2. Checks that at least one signer authorizes the full set of operations
    /// 3. Ensures signers have the required permissions for the requested operations
    ///
    ///
    /// # Arguments
    /// * `env` - The contract environment
    /// * `signature_payload` - Hash of the data that was signed
    /// * `auth_payloads` - Map of signer keys to their signature proofs
    /// * `auth_contexts` - List of operations being authorized
    ///
    /// # Returns
    /// * `Ok(())` if authorization succeeds
    /// * `Err(Error)` if authorization fails for any reason
    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        auth_payloads: SignatureProofs,
        auth_contexts: Vec<Context>,
    ) -> Result<(), Error> {
        Self::extend_instance_ttl(&env);
        if let Some(pause) = ActivePause::find(&env)? {
            pause.authorize_recovery(&env, &auth_contexts)?;
        }
        Authorizer::check(&env, signature_payload, &auth_payloads, &auth_contexts)?;
        Authorizer::call_plugins_on_auth(&env, &auth_contexts)?;
        Ok(())
    }
}
