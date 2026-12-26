//! The store of the response cache: responses in memory, up to a budget, shared by every core.

mod region;
mod segment;

/// A body up to this size is written to the socket in one go, so its segment is not held for
/// long. A larger one counts as a reader of its segment.
const SMALL_BODY: usize = 64 * 1024;
