//! Transaction payment wrapper that bounds signed transaction pool priorities
//! strictly below `pallet-validator` unsigned consensus extrinsics.

use alloc::vec::Vec;
use codec::{Decode, DecodeWithMemTracking, Encode};
use frame_support::{
	dispatch::{DispatchClass, DispatchInfo, PostDispatchInfo},
	weights::Weight,
};
use sp_runtime::{
	traits::{
		DispatchInfoOf, Dispatchable, Implication, PostDispatchInfoOf, TransactionExtension,
		TransactionExtensionMetadata, ValidateResult,
	},
	transaction_validity::{TransactionPriority, TransactionSource, TransactionValidityError},
	DispatchResult,
};

/// Priority ceiling for signed `Operational` transactions, strictly below the
/// lowest `pallet-validator` stall-prevote base priority.
pub const MAX_SIGNED_OPERATIONAL_PRIORITY: TransactionPriority =
	pallet_validator::stall_prevote_priority_floor(crate::configs::ValidatorUnsignedPriority::get())
		.saturating_sub(1);

/// Priority ceiling for signed `Normal` transactions, strictly below signed
/// `Operational` transactions.
pub const MAX_SIGNED_NORMAL_PRIORITY: TransactionPriority =
	MAX_SIGNED_OPERATIONAL_PRIORITY.saturating_sub(1);

type Inner<T> = pallet_transaction_payment::ChargeTransactionPayment<T>;
type TipOf<T> = <<T as pallet_transaction_payment::Config>::OnChargeTransaction as pallet_transaction_payment::OnChargeTransaction<T>>::Balance;
type InnerVal<T> =
	<Inner<T> as TransactionExtension<<T as frame_system::Config>::RuntimeCall>>::Val;
type InnerPre<T> =
	<Inner<T> as TransactionExtension<<T as frame_system::Config>::RuntimeCall>>::Pre;

/// [`pallet_transaction_payment::ChargeTransactionPayment`] whose reported pool
/// priority is capped below validator unsigned extrinsics.
///
/// Encoding, identifier, and type information match the wrapped extension so
/// signers and metadata readers see the stock layout.
#[derive(Encode, Decode, DecodeWithMemTracking, Clone, Eq, PartialEq)]
pub struct ChargeTransactionPaymentCapped<T: pallet_transaction_payment::Config>(pub Inner<T>);

impl<T: pallet_transaction_payment::Config> ChargeTransactionPaymentCapped<T>
where
	T::RuntimeCall: Dispatchable<Info = DispatchInfo, PostInfo = PostDispatchInfo>,
{
	pub fn from(tip: TipOf<T>) -> Self {
		Self(Inner::from(tip))
	}
}

impl<T: pallet_transaction_payment::Config> scale_info::TypeInfo
	for ChargeTransactionPaymentCapped<T>
where
	Inner<T>: scale_info::TypeInfo + 'static,
{
	type Identity = Inner<T>;

	fn type_info() -> scale_info::Type {
		Inner::<T>::type_info()
	}
}

impl<T: pallet_transaction_payment::Config> core::fmt::Debug
	for ChargeTransactionPaymentCapped<T>
{
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		self.0.fmt(f)
	}
}

impl<T: pallet_transaction_payment::Config> TransactionExtension<T::RuntimeCall>
	for ChargeTransactionPaymentCapped<T>
where
	T::RuntimeCall: Dispatchable<Info = DispatchInfo, PostInfo = PostDispatchInfo>,
{
	const IDENTIFIER: &'static str = <Inner<T> as TransactionExtension<T::RuntimeCall>>::IDENTIFIER;
	type Implicit = ();
	type Val = InnerVal<T>;
	type Pre = InnerPre<T>;

	fn metadata() -> Vec<TransactionExtensionMetadata> {
		<Inner<T> as TransactionExtension<T::RuntimeCall>>::metadata()
	}

	fn weight(&self, call: &T::RuntimeCall) -> Weight {
		self.0.weight(call)
	}

	fn validate(
		&self,
		origin: <T as frame_system::Config>::RuntimeOrigin,
		call: &T::RuntimeCall,
		info: &DispatchInfoOf<T::RuntimeCall>,
		len: usize,
		self_implicit: Self::Implicit,
		inherited_implication: &impl Implication,
		source: TransactionSource,
	) -> ValidateResult<Self::Val, T::RuntimeCall> {
		let (mut validity, val, origin) = self.0.validate(
			origin,
			call,
			info,
			len,
			self_implicit,
			inherited_implication,
			source,
		)?;
		let cap = match info.class {
			DispatchClass::Normal => MAX_SIGNED_NORMAL_PRIORITY,
			DispatchClass::Operational => MAX_SIGNED_OPERATIONAL_PRIORITY,
			DispatchClass::Mandatory => TransactionPriority::MAX,
		};
		validity.priority = validity.priority.min(cap);
		Ok((validity, val, origin))
	}

	fn prepare(
		self,
		val: Self::Val,
		origin: &<T as frame_system::Config>::RuntimeOrigin,
		call: &T::RuntimeCall,
		info: &DispatchInfoOf<T::RuntimeCall>,
		len: usize,
	) -> Result<Self::Pre, TransactionValidityError> {
		self.0.prepare(val, origin, call, info, len)
	}

	fn post_dispatch_details(
		pre: Self::Pre,
		info: &DispatchInfoOf<T::RuntimeCall>,
		post_info: &PostDispatchInfoOf<T::RuntimeCall>,
		len: usize,
		result: &DispatchResult,
	) -> Result<Weight, TransactionValidityError> {
		<Inner<T> as TransactionExtension<T::RuntimeCall>>::post_dispatch_details(
			pre, info, post_info, len, result,
		)
	}
}
