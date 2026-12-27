//! GRANDPA authority set tracking, GHOST commit verification, precommit and
//! stall-prevote verification, and equivocation deduplication.

mod ancestry;
mod commit;
mod equivocation;
mod forced_window;
mod resolution;
mod rotation;
mod sets;
mod votes;

use ancestry::supermajority_threshold;
pub use ancestry::CommitAncestryChain;
pub use equivocation::{
	EquivocationVerifyError, MAX_KEY_OWNER_PROOF_BYTES, MAX_KEY_OWNER_PROOF_NODES,
};
use resolution::{LookupPolicy, ResolvedCommitSet, RetainedGrandpaSet};
pub(crate) use votes::StallPrevoteAssessment;
