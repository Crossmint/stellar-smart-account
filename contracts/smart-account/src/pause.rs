use smart_account_interfaces::{PauseConfig, PauseRegistryClient};
use soroban_sdk::{
    auth::{Context, ContractContext},
    contracttype, symbol_short, Env, Symbol, Vec,
};
use storage::Storage;

use crate::error::Error;
use crate::events::WalletRecoveredEvent;

const PAUSE_LINK_KEY: Symbol = symbol_short!("pause");
const RECOVERY_FN: &str = "execute_permissioned";

#[contracttype]
#[derive(Clone)]
pub struct PauseLink {
    pub config: PauseConfig,
    recovered_nonce: u64,
}

impl PauseLink {
    pub fn establish(env: &Env, config: PauseConfig) -> Result<(), Error> {
        let link = PauseLink {
            config,
            recovered_nonce: 0,
        };
        link.paused(env)?;
        Storage::instance().store(env, &PAUSE_LINK_KEY, &link)?;
        Ok(())
    }

    pub fn load(env: &Env) -> Option<Self> {
        Storage::instance().get(env, &PAUSE_LINK_KEY)
    }

    fn registry<'a>(&self, env: &Env) -> PauseRegistryClient<'a> {
        PauseRegistryClient::new(env, &self.config.registry)
    }

    fn paused(&self, env: &Env) -> Result<bool, Error> {
        match self.registry(env).try_is_paused(
            &env.current_contract_address(),
            &self.config.project_key_hash,
            &self.recovered_nonce,
        ) {
            Ok(Ok(paused)) => Ok(paused),
            _ => Err(Error::PauseRegistryUnreachable),
        }
    }
}

pub struct ActivePause(PauseLink);

impl ActivePause {
    pub fn find(env: &Env) -> Result<Option<Self>, Error> {
        let Some(link) = PauseLink::load(env) else {
            return Ok(None);
        };
        Ok(link.paused(env)?.then_some(ActivePause(link)))
    }

    pub fn authorize_recovery(&self, env: &Env, contexts: &Vec<Context>) -> Result<(), Error> {
        if !Self::is_recovery(env, contexts) {
            return Err(Error::WalletPaused);
        }
        let pauser = self.0.registry(env).pauser();
        let account = env.custom_account();
        if !account.get_delegated_signers().contains(&pauser) {
            return Err(Error::WalletPaused);
        }
        account.delegate_auth(&pauser);
        Ok(())
    }

    pub fn end(mut self, env: &Env) -> Result<(), Error> {
        self.0.recovered_nonce = self.0.registry(env).pause_nonce();
        Storage::instance().update(env, &PAUSE_LINK_KEY, &self.0)?;
        WalletRecoveredEvent {
            recovered_nonce: self.0.recovered_nonce,
        }
        .publish(env);
        Ok(())
    }

    fn is_recovery(env: &Env, contexts: &Vec<Context>) -> bool {
        contexts.len() == 1
            && matches!(
                contexts.first(),
                Some(Context::Contract(ContractContext { contract, fn_name, .. }))
                    if contract == env.current_contract_address()
                        && fn_name == Symbol::new(env, RECOVERY_FN)
            )
    }
}
