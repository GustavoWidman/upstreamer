//! Steps that decide whether a request may go on.

use crate::plan::{Action, Block};

/// Tells every auth step of a site's routes where it is ([`crate::plan::AuthPlan::at`]).
/// Returns whether there is one, or an error for a step too far into a block to be named.
pub(crate) fn place(block: &mut Block) -> Result<bool, TooFar> {
    fn walk(block: &mut Block, at: &mut Vec<u16>) -> Result<bool, TooFar> {
        let mut found = false;
        for (index, step) in block.steps.iter_mut().enumerate() {
            let known = u16::try_from(index);
            at.push(known.unwrap_or(u16::MAX));
            let here = match &mut step.action {
                Action::Auth(auth) => {
                    auth.at = at.as_slice().into();
                    true
                }
                Action::Block(nested) => walk(nested, at)?,
                _ => false,
            };
            at.pop();
            if here && known.is_err() {
                return Err(TooFar);
            }
            found |= here;
        }
        Ok(found)
    }
    walk(block, &mut Vec::new())
}

/// An auth step that has more than 65535 steps before it in a block.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TooFar;
