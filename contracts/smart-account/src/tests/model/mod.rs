//! Model tests for the properties in `security/properties.md`. Each test
//! generates inputs or call sequences, runs them on the real Soroban host, and
//! compares the result with the property list.

mod check_auth;
mod migration;
mod signer_set;
mod spending;
mod world;
