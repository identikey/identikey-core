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
//! The witness role is a later module beside `registrar`, with its own
//! tables, its own router, and its own base path.
//!
//! Every check of an entry is the `identikey-group` verifier's. Nothing in
//! this crate re-implements a rule the verifier applies.

pub mod registrar;
pub mod wire;
