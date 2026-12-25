use super::*;
use crate::validator::test_helpers::block_hash_window;
use sp_blockchain::Error;
use sp_runtime::traits::Header as _;
use std::cell::{Cell, RefCell};

fn entries(count: usize) -> Vec<UnchallengedStateProofEntry> {
	(1..=count).map(|i| {
		let hash = H256::from_low_u64_be(i as u64);
		UnchallengedStateProof {
			session_index: 1,
			slot: 0,
			validator: hash.0.into(),
			challenge_block: i as BlockNumber,
			block_hash: hash,
			digest: hash,
		}
	}).collect()
}

#[derive(Clone, Copy, Default)]
enum Fault {
	#[default]
	None,
	Orphan,
	Route,
	Missing,
	Backend,
	FailBefore(H256),
	Walk,
	ProofMissing,
	ProofBackend,
	ProofWalk,
	Limit,
	Header,
	NoHeader,
}

#[derive(Default)]
struct Backend {
	fault: Cell<Fault>,
	digests: RefCell<Vec<H256>>,
	proofs: RefCell<Vec<H256>>,
}

fn backend_failure() -> Error {
	Error::Backend("read error".into())
}

impl ScannerBackend for Backend {
	fn ancestor(&self, _: H256, _: H256) -> Result<bool, Error> {
		match self.fault.get() {
			Fault::Orphan => Ok(false),
			Fault::Route => Err(backend_failure()),
			_ => Ok(true),
		}
	}

	fn digest(&self, key: &ChallengeKey) -> Result<H256, StateReadError> {
		self.digests.borrow_mut().push(key.block_hash);
		match self.fault.get() {
			Fault::Missing => Err(Error::UnknownBlock("pruned".into()).into()),
			Fault::FailBefore(hash) if key.block_hash < hash => Err(backend_failure().into()),
			Fault::Backend => Err(backend_failure().into()),
			Fault::Walk => Err(StateReadError::Walk(pallet_validator::StateChallengeError::TrieError)),
			_ => Ok(key.block_hash),
		}
	}

	fn proof(&self, key: &ChallengeKey) -> Result<(H256, Vec<Vec<u8>>), ProofError> {
		self.proofs.borrow_mut().push(key.block_hash);
		match self.fault.get() {
			Fault::ProofMissing => Err(ProofError::Read(Error::MissingHeader("pruned".into()).into())),
			Fault::ProofBackend => Err(ProofError::Read(backend_failure().into())),
			Fault::ProofWalk => Err(ProofError::Read(StateReadError::Walk(
				pallet_validator::StateChallengeError::TrieError,
			))),
			Fault::Limit => Err(ProofError::NodeLimit),
			_ => Ok((key.block_hash, vec![vec![1]])),
		}
	}

	fn header(&self, hash: H256) -> Result<Option<Header>, Error> {
		match self.fault.get() {
			Fault::Header => Err(backend_failure()),
			Fault::NoHeader => Ok(None),
			_ => Ok(Some(Header::new(
				hash.to_low_u64_be() as u32, H256::zero(), hash, H256::zero(), Default::default(),
			))),
		}
	}
}

struct Scan {
	io: Backend,
	cache: Mutex<BoundedDigestCache>,
	parent: H256,
	height: BlockNumber,
	list: Vec<UnchallengedStateProofEntry>,
	now: Instant,
}

impl Scan {
	fn new(count: usize) -> Self {
		Self {
			io: Backend::default(),
			cache: Mutex::new(BoundedDigestCache::new(DIGEST_CACHE_CAPACITY)),
			parent: H256::repeat_byte(42),
			height: count as BlockNumber,
			list: entries(count),
			now: Instant::now(),
		}
	}

	fn mismatch(count: usize) -> Self {
		let mut scan = Self::new(count);
		scan.list.last_mut().unwrap().digest = H256::zero();
		scan
	}

	fn run(&self) -> Evaluation<Option<InherentPayload>> {
		scan_unchallenged_proofs(&self.cache, &self.io, self.parent, self.height,
			block_hash_window(), &self.list, self.now)
	}

	fn walks(&self) -> (usize, usize) {
		(self.io.digests.borrow().len(), self.io.proofs.borrow().len())
	}

	fn cached(&self, index: usize) -> Option<CachedStateDigest> {
		self.cache.lock().unwrap().map.get(&ChallengeKey::from(&self.list[index])).copied()
	}
}

#[test]
fn updating_the_oldest_digest_does_not_move_it_past_the_fifo_boundary() {
	let keys: Vec<_> = entries(3).iter().map(ChallengeKey::from).collect();
	let mut cache = BoundedDigestCache::new(2);
	let value = CachedStateDigest::Computed(H256::zero());
	for key in &keys[..2] { cache.insert(key.clone(), value); }
	let replacement = CachedStateDigest::Computed(keys[0].block_hash);
	cache.insert(keys[0].clone(), replacement);
	assert_eq!(cache.map.get(&keys[0]).copied(), Some(replacement));
	assert_eq!(cache.len(), 2);
	cache.insert(keys[2].clone(), value);
	assert_eq!(cache.map.get(&keys[0]), None);
	assert_eq!(cache.map.get(&keys[1]).copied(), Some(value));
	assert_eq!(cache.map.get(&keys[2]).copied(), Some(value));
	assert_eq!(cache.len(), 2);
}

#[test]
fn scan_prunes_only_sessions_before_the_earliest_outstanding_record() {
	let mut scan = Scan::new(3);
	for (index, entry) in scan.list.iter_mut().enumerate() {
		entry.session_index = index as u32 + 1;
	}
	assert_eq!(scan.run(), Evaluation::Complete(None));
	let oldest = ChallengeKey::from(&scan.list.remove(0));
	assert_eq!(scan.run(), Evaluation::Complete(None));
	let cache = scan.cache.lock().unwrap();
	assert_eq!(cache.map.get(&oldest), None);
	assert_eq!(cache.len(), 2);
	assert_eq!(cache.lowest_session, Some(2));
	assert_eq!(scan.walks(), (3, 0));
}

#[test]
fn scan_excludes_genesis_even_inside_the_hash_window() {
	let mut scan = Scan::new(2);
	scan.list[0].challenge_block = 0;
	assert_eq!(scan.run(), Evaluation::Complete(None));
	assert_eq!(*scan.io.digests.borrow(), [scan.list[1].block_hash]);
}

#[test]
fn scan_includes_the_oldest_retained_hash_through_the_parent() {
	let mut scan = Scan::new(4);
	let window = block_hash_window();
	scan.height = 2 * window;
	for (entry, number) in scan.list.iter_mut().zip([window, window + 1, scan.height, scan.height + 1]) {
		entry.challenge_block = number;
	}
	assert_eq!(scan.run(), Evaluation::Complete(None));
	assert_eq!(*scan.io.digests.borrow(), [scan.list[1].block_hash, scan.list[2].block_hash]);
}

#[test]
fn orphan_status_does_not_poison_a_later_canonical_read() {
	let scan = Scan::new(1);
	scan.io.fault.set(Fault::Orphan);
	assert_eq!(scan.run(), Evaluation::Complete(None));
	assert_eq!(scan.walks(), (0, 0));
	scan.io.fault.set(Fault::None);
	assert_eq!(scan.run(), Evaluation::Complete(None));
	assert_eq!(scan.walks(), (1, 0));
}

#[test]
fn transient_failures_never_install_a_cooldown() {
	for fault in [Fault::Route, Fault::Backend, Fault::Walk] {
		let scan = Scan::mismatch(1);
		scan.io.fault.set(fault);
		assert_eq!(scan.run(), Evaluation::Incomplete(None));
		assert_eq!(scan.cached(0), None);
		scan.io.fault.set(Fault::None);
		assert!(matches!(scan.run(), Evaluation::Complete(Some(_))));
		assert_eq!(scan.walks(), (if matches!(fault, Fault::Route) { 1 } else { 2 }, 1));
	}
}

#[test]
fn transient_proof_or_header_errors_reuse_the_digest_immediately() {
	for fault in [Fault::ProofBackend, Fault::ProofWalk, Fault::Header] {
		let scan = Scan::mismatch(1);
		scan.io.fault.set(fault);
		assert_eq!(scan.run(), Evaluation::Incomplete(None));
		assert_eq!(scan.cached(0), Some(CachedStateDigest::Computed(scan.list[0].block_hash)));
		scan.io.fault.set(Fault::None);
		assert!(matches!(scan.run(), Evaluation::Complete(Some(_))));
		assert_eq!(scan.walks(), (1, 2));
	}
}

#[test]
fn missing_state_retries_at_the_original_deadline_without_repeating_a_saved_digest() {
	for fault in [Fault::Missing, Fault::ProofMissing, Fault::NoHeader] {
		let mut scan = Scan::mismatch(1);
		scan.io.fault.set(fault);
		let until = scan.now + Duration::from_secs(2);
		let expected = (!matches!(fault, Fault::Missing)).then_some(scan.list[0].block_hash);
		assert_eq!(scan.run(), Evaluation::Incomplete(None));
		let first = scan.walks();
		scan.io.fault.set(Fault::None);
		scan.now = until - Duration::from_nanos(1);
		assert_eq!(scan.run(), Evaluation::Incomplete(None));
		assert_eq!(scan.walks(), first);
		assert_eq!(scan.cached(0), Some(CachedStateDigest::RetryAfter { until, expected }));
		scan.now = until;
		assert!(matches!(scan.run(), Evaluation::Complete(Some(_))));
		assert_eq!(scan.walks(), if expected.is_some() { (1, 2) } else { (2, 1) });
		assert_eq!(scan.cached(0), Some(CachedStateDigest::Computed(scan.list[0].block_hash)));
	}
}

#[test]
fn a_parent_specific_proof_limit_does_not_poison_the_challenge_cache() {
	let mut scan = Scan::mismatch(1);
	scan.io.fault.set(Fault::Limit);
	assert_eq!(scan.run(), Evaluation::Complete(None));
	scan.parent = H256::repeat_byte(43);
	scan.io.fault.set(Fault::None);
	assert!(matches!(scan.run(), Evaluation::Complete(Some(_))));
	assert_eq!(scan.walks(), (1, 2));
}

#[test]
fn a_matching_last_walk_completes_only_if_no_other_walk_is_needed() {
	for count in [MAX_WALKS - 1, MAX_WALKS, MAX_WALKS + 1] {
		let scan = Scan::new(count);
		let first = scan.run();
		assert_eq!(scan.walks(), (count.min(MAX_WALKS), 0));
		assert_eq!(first, if count <= MAX_WALKS {
			Evaluation::Complete(None)
		} else {
			Evaluation::Incomplete(None)
		});
		assert_eq!(scan.run(), Evaluation::Complete(None));
		assert_eq!(scan.walks(), (count, 0));
	}
}

#[test]
fn a_mismatch_on_the_last_walk_resumes_with_proof_recording() {
	let scan = Scan::mismatch(MAX_WALKS);
	assert_eq!(scan.run(), Evaluation::Incomplete(None));
	assert_eq!(scan.walks(), (8, 0));
	assert_eq!(scan.cached(7), Some(CachedStateDigest::Computed(scan.list[7].block_hash)));
	let Evaluation::Complete(Some(InherentPayload::ChallengeStateProof {
		offender, session_index, slot, header, proof_nodes,
	})) = scan.run() else { panic!("missing fraud proof") };
	assert_eq!(offender, scan.list[7].validator);
	assert_eq!((session_index, slot), (scan.list[7].session_index, scan.list[7].slot));
	assert_eq!(*header.number(), scan.list[7].challenge_block);
	assert_eq!(proof_nodes, [vec![1]]);
	assert_eq!(scan.walks(), (8, 1));
}

#[test]
fn proof_recording_can_consume_the_last_walk() {
	let scan = Scan::mismatch(MAX_WALKS - 1);
	assert!(matches!(scan.run(), Evaluation::Complete(Some(_))));
	assert_eq!(scan.walks(), (7, 1));
}

#[test]
fn failed_proof_walks_count_toward_the_limit_and_cannot_starve_later_entries() {
	let mut scan = Scan::new(MAX_WALKS);
	for entry in &mut scan.list { entry.digest = H256::zero(); }
	scan.io.fault.set(Fault::ProofBackend);
	assert_eq!(scan.run(), Evaluation::Incomplete(None));
	assert_eq!(scan.walks(), (4, 4));
	scan.io.fault.set(Fault::None);
	assert!(matches!(scan.run(), Evaluation::Complete(Some(_))));
	assert_eq!(scan.io.proofs.borrow().last(), Some(&scan.list[4].block_hash));
}

#[test]
fn failed_digest_walks_resume_at_the_first_deferred_entry_then_wrap_once() {
	let scan = Scan::new(MAX_WALKS + 1);
	scan.io.fault.set(Fault::Backend);
	assert_eq!(scan.run(), Evaluation::Incomplete(None));
	assert_eq!(scan.walks(), (8, 0));
	assert_eq!(scan.run(), Evaluation::Incomplete(None));
	let calls = scan.io.digests.borrow();
	assert_eq!(calls.len(), 16);
	assert_eq!(calls[8], scan.list[8].block_hash);
	assert_eq!(&calls[9..], &calls[..7]);
}

#[test]
fn a_deferred_fraud_proof_survives_advancing_parents_and_list_changes() {
	for reordered in [false, true] {
		let mut scan = Scan::mismatch(MAX_WALKS + 1);
		let deferred = scan.list.last().unwrap().clone();
		scan.io.fault.set(Fault::FailBefore(deferred.block_hash));
		assert_eq!(scan.run(), Evaluation::Incomplete(None));
		assert_eq!(scan.walks(), (MAX_WALKS, 0));

		scan.parent = H256::repeat_byte(43);
		scan.height += 1;
		if reordered { scan.list.swap(1, MAX_WALKS); }
		let Evaluation::Complete(Some(InherentPayload::ChallengeStateProof { offender, header, .. })) =
			scan.run() else { panic!("expected the deferred fraud proof") };
		assert_eq!(offender, deferred.validator);
		assert_eq!(*header.number(), deferred.challenge_block);
		assert_eq!(scan.walks(), (MAX_WALKS + 1, 1));
		assert_eq!(scan.io.proofs.borrow().as_slice(), [deferred.block_hash]);
	}
}

#[test]
fn a_removed_resume_key_restarts_scanning_at_the_first_entry() {
	let mut scan = Scan::new(MAX_WALKS + 1);
	scan.io.fault.set(Fault::Backend);
	assert_eq!(scan.run(), Evaluation::Incomplete(None));
	scan.list.pop();
	assert_eq!(scan.run(), Evaluation::Incomplete(None));
	assert_eq!(scan.io.digests.borrow()[MAX_WALKS], scan.list[0].block_hash);
}

#[test]
fn an_expired_missing_snapshot_becomes_a_miss_even_if_the_next_read_fails() {
	let mut scan = Scan::new(1);
	scan.io.fault.set(Fault::Missing);
	assert_eq!(scan.run(), Evaluation::Incomplete(None));
	scan.now += STATE_RETRY_DELAY;
	scan.io.fault.set(Fault::Backend);
	assert_eq!(scan.run(), Evaluation::Incomplete(None));
	assert_eq!(scan.cached(0), None);
	assert_eq!(scan.walks(), (2, 0));
	scan.io.fault.set(Fault::None);
	assert_eq!(scan.run(), Evaluation::Complete(None));
	assert_eq!(scan.cached(0), Some(CachedStateDigest::Computed(scan.list[0].digest)));
}

#[test]
fn a_saved_digest_survives_a_temporary_failure_after_cooldown() {
	let mut scan = Scan::mismatch(1);
	scan.io.fault.set(Fault::ProofMissing);
	assert_eq!(scan.run(), Evaluation::Incomplete(None));
	scan.now += STATE_RETRY_DELAY;
	scan.io.fault.set(Fault::ProofBackend);
	assert_eq!(scan.run(), Evaluation::Incomplete(None));
	assert_eq!(scan.cached(0), Some(CachedStateDigest::Computed(scan.list[0].block_hash)));
	scan.io.fault.set(Fault::None);
	assert!(matches!(scan.run(), Evaluation::Complete(Some(_))));
	assert_eq!(scan.walks(), (1, 3));
}
