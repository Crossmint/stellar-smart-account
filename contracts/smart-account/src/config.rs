use soroban_sdk::symbol_short;

pub const PLUGINS_KEY: soroban_sdk::Symbol = symbol_short!("plugins");
pub const ADMIN_COUNT_KEY: soroban_sdk::Symbol = symbol_short!("admin_cnt");
pub const CONTRACT_VERSION_KEY: soroban_sdk::Symbol = symbol_short!("version");
pub const PAUSE_CONFIG_KEY: soroban_sdk::Symbol = symbol_short!("pause_cfg");
pub const UNPAUSE_NONCE_KEY: soroban_sdk::Symbol = symbol_short!("unpause_n");
pub const SIGNER_GENERATION_KEY: soroban_sdk::Symbol = symbol_short!("signr_gen");
pub const CURRENT_CONTRACT_VERSION: u32 = 4;

pub const DAY_IN_LEDGERS: u32 = 17_280;
pub const INSTANCE_TTL_THRESHOLD: u32 = 7 * DAY_IN_LEDGERS;
pub const INSTANCE_EXTEND_TO: u32 = 30 * DAY_IN_LEDGERS;
pub const PERSISTENT_TTL_THRESHOLD: u32 = 7 * DAY_IN_LEDGERS;
pub const PERSISTENT_EXTEND_TO: u32 = 30 * DAY_IN_LEDGERS;
pub const MAX_PLUGINS: u32 = 10;
pub const MAX_RESET_WINDOW_SECS: u64 = 5 * 365 * 86_400;
pub const MAX_ALLOWED_RECIPIENTS: u32 = 50;
pub const MAX_MULTISIG_MEMBERS: u32 = 20;
pub const MAX_MULTISIG_KEY_BYTES: u32 = 4 * 2_592;

pub const TOPIC_SIGNER: soroban_sdk::Symbol = symbol_short!("signer");
pub const TOPIC_PLUGIN: soroban_sdk::Symbol = symbol_short!("plugin");
pub const TOPIC_POLICY: soroban_sdk::Symbol = symbol_short!("policy");

pub const VERB_ADDED: soroban_sdk::Symbol = symbol_short!("added");
pub const VERB_UPDATED: soroban_sdk::Symbol = symbol_short!("updated");
pub const VERB_REVOKED: soroban_sdk::Symbol = symbol_short!("revoked");
pub const VERB_INSTALLED: soroban_sdk::Symbol = symbol_short!("installed");
pub const VERB_UNINSTALLED: soroban_sdk::Symbol = symbol_short!("uninst");
pub const VERB_UNINSTALL_FAILED: soroban_sdk::Symbol = symbol_short!("uninsterr");
pub const VERB_AUTH_FAILED: soroban_sdk::Symbol = symbol_short!("autherr");
pub const VERB_CALLBACK_FAILED: soroban_sdk::Symbol = symbol_short!("cbfailed");
