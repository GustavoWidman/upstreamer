//! The shared cache of origin responses: what may be stored and for how long ([`policy`]), and
//! where it is kept ([`store`]).

pub(crate) mod policy;
pub(crate) mod store;
