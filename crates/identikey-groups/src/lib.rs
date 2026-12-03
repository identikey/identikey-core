//! Services for IdentiKey groups, as identikey-protocol
//! `docs/standards/identikey-group-service-v1.md` ("the profile") describes
//! them.
//!
//! - [`wire`]: what both roles share. The CBOR shapes of profile 2.3, the
//!   `Error` map and status table of section 7, the path forms of 2.2, the
//!   request body limit, and reading a `Settled` (group standard §13) out
//!   of a request.
//! - [`registrar`]: the registrar role (profile section 5): its store, its
//!   routes, its operator limits, and the maintenance that prunes founding
//!   proposals.
//!
//! - [`witness`]: the witness role (profile section 6): its register, its
//!   routes, receipt inspection, recovery, and the operator's admission. It
//!   shares no table with the registrar.
//!
//! Every check of an entry is the `identikey-group` verifier's. Nothing in
//! this crate re-implements a rule the verifier applies.

mod check;

pub mod registrar;
pub mod wire;
pub mod witness;
