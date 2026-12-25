// Multi-node integration check for validator escrow staking, weighted GRANDPA
// authority rotation, live commit anchoring, staggered state-tree challenges,
// proportional session rewards, and finality-gated unbonding.

const {
    addressHex,
    connect,
    pair,
    sessionContainsValidator,
    submitExtrinsic,
    waitBlockAt,
    waitFinalizedAt,
    waitForSessionRotations,
} = require("../../js-scripts/lib");
const { blake2AsHex, decodeAddress } = require("@polkadot/util-crypto");
const { u8aToHex } = require("@polkadot/util");

async function scanEventsRange(api, fromBlock, toBlock) {
    const anchored = [];
    const stateProofs = [];
    const distributed = [];
    const unbonding = [];
    const refunded = [];

    for (let h = fromBlock; h <= toBlock; h += 1) {
        const hash = await api.rpc.chain.getBlockHash(h);
        const apiAt = await api.at(hash);
        const records = await apiAt.query.system.events();
        for (const { event } of records) {
            if (event.section !== "validator") continue;
            if (event.method === "FinalityAnchored") {
                anchored.push({
                    block: h,
                    setId: event.data[0].toNumber(),
                    round: event.data[1].toNumber(),
                    targetNumber: event.data[2].toNumber(),
                    voterCount: event.data[4].toNumber(),
                });
            } else if (event.method === "StateProofSubmitted") {
                stateProofs.push({
                    block: h,
                    who: event.data[0].toString(),
                    sessionIndex: event.data[1].toNumber(),
                    slot: event.data[2].toNumber(),
                    challengeBlock: event.data[3].toNumber(),
                });
            } else if (event.method === "SessionRewardsDistributed") {
                distributed.push({
                    block: h,
                    sessionIndex: event.data[0].toNumber(),
                    totalPaid: event.data[1].toBigInt(),
                    toTreasury: event.data[2].toBigInt(),
                });
            } else if (event.method === "UnbondingScheduled") {
                unbonding.push({
                    block: h,
                    who: event.data[0].toString(),
                    amount: event.data[1].toBigInt(),
                    unlockBlock: event.data[2].toNumber(),
                });
            } else if (event.method === "BondRefunded") {
                refunded.push({
                    block: h,
                    who: event.data[0].toString(),
                    amount: event.data[1].toBigInt(),
                });
            }
        }
    }
    return { anchored, stateProofs, distributed, unbonding, refunded };
}

async function qualifyIdentity(api, registrar, account) {
    const empty = "0x";
    const info = {
        display: "Dave",
        avatar: empty,
        bio: empty,
        web: empty,
        email: empty,
        github: empty,
        matrix: empty,
        x: "dave_validator",
        telegram: empty,
        discord: empty,
    };
    await submitExtrinsic(api, account, api.tx.identity.setIdentity(info));
    await submitExtrinsic(api, account, api.tx.identity.requestJudgement(0, 0));

    const reg = await api.query.identity.identityOf(account.address);
    if (reg.isNone) throw new Error("identity registration missing after setIdentity");
    const identityHash = blake2AsHex(reg.unwrap().info.toU8a(), 256);
    await submitExtrinsic(
        api,
        registrar,
        api.tx.identity.provideJudgement(0, account.address, "Reasonable", identityHash),
    );
}

async function run(_zombie, networkInfo, _args) {
    let aliceApi = null;
    let bobApi = null;
    let daveApi = null;
    let eveApi = null;

    try {
        aliceApi = await connect(networkInfo, "alice");
        bobApi = await connect(networkInfo, "bob");
        daveApi = await connect(networkInfo, "dave");
        eveApi = await connect(networkInfo, "eve");
        const roles = (await eveApi.rpc.system.nodeRoles()).map((role) => role.type);
        if (!roles.includes("Full") || roles.includes("Authority")) {
            throw new Error(`expected Eve to be a Full observer, got roles [${roles.join(", ")}]`);
        }
        const alice = await pair("//Alice");
        const bob = await pair("//Bob");
        const dave = await pair("//Dave");
        const minBond = aliceApi.consts.validator.minBond.toBigInt();
        const weightUnit = aliceApi.consts.validator.weightUnit.toBigInt();
        const aliceBond = minBond * 2n;
        const bobBond = minBond;
        const daveBond = minBond * 4n;

        await waitBlockAt(aliceApi, 2);
        console.log("📜", `chain live; minBond=${minBond}`);

        // 1. Alice tops up her genesis slot with 2x MinBond.
        await submitExtrinsic(aliceApi, alice, aliceApi.tx.validator.lock(aliceBond));
        console.log("📜", `alice bonded ${aliceBond}`);

        // 2. Dave qualifies identity, rotates keys on its own node, registers keys,
        //    and bonds 4x MinBond (2 to 1 weight ratio vs Alice) while still in session 0.
        await qualifyIdentity(aliceApi, alice, dave);
        const ownerBytes = u8aToHex(decodeAddress(dave.address));
        const generated = (await daveApi.rpc.author.rotateKeysWithOwner(ownerBytes)).toJSON();
        await submitExtrinsic(
            aliceApi,
            dave,
            aliceApi.tx.session.setKeys(generated.keys, generated.proof),
        );
        await submitExtrinsic(aliceApi, dave, aliceApi.tx.validator.lock(daveBond));
        const daveLockBlock = (await aliceApi.rpc.chain.getHeader()).number.toNumber();
        await waitFinalizedAt(aliceApi, daveLockBlock);
        console.log("📜", `dave qualified, set keys, and bonded ${daveBond} at block #${daveLockBlock}`);

        // 3. Bob joins while pending and immediately exits in the same block to exercise
        //    UnbondingScheduled, finality-gated hold, and automatic BondRefunded.
        await qualifyIdentity(aliceApi, alice, bob);
        const bobOwnerBytes = u8aToHex(decodeAddress(bob.address));
        const bobKeys = (await bobApi.rpc.author.rotateKeysWithOwner(bobOwnerBytes)).toJSON();
        await submitExtrinsic(aliceApi, bob, aliceApi.tx.session.setKeys(bobKeys.keys, bobKeys.proof));
        await submitExtrinsic(
            aliceApi,
            bob,
            aliceApi.tx.utility.batchAll([
                aliceApi.tx.validator.lock(bobBond),
                aliceApi.tx.validator.requestExit(),
            ]),
        );
        const bobExitBlock = (await aliceApi.rpc.chain.getHeader()).number.toNumber();
        await waitFinalizedAt(aliceApi, bobExitBlock);
        const bobBondInfo = await aliceApi.query.validator.validatorBonds(bob.address);
        if (
            bobBondInfo.isNone ||
            !bobBondInfo.unwrap().status.isExitRequested ||
            bobBondInfo.unwrap().unlockBlock.isNone
        ) {
            throw new Error("expected bob pending exit to schedule unbonding immediately");
        }
        const bobUnlockBlock = bobBondInfo.unwrap().unlockBlock.unwrap().toNumber();
        console.log("📜", `bob scheduled unbonding at block #${bobExitBlock}, unlockBlock=#${bobUnlockBlock}`);

        const totalEscrow = (await aliceApi.query.validator.totalBondedEscrow()).toBigInt();
        if (totalEscrow !== aliceBond + bobBond + daveBond) {
            throw new Error(
                `unexpected TotalBondedEscrow: got ${totalEscrow}, expected ${aliceBond + bobBond + daveBond}`,
            );
        }

        // 3. Wait until Dave sits in the active session set (rotates Pending -> Queued -> Sitting).
        let daveSittingSession = null;
        for (let step = 0; step < 3; step += 1) {
            const cur = await waitForSessionRotations(aliceApi, 1);
            const sitting = await sessionContainsValidator(aliceApi, dave.address);
            console.log("📜", `rotated to session ${cur}, dave sitting=${sitting}`);
            if (sitting) {
                daveSittingSession = cur;
                break;
            }
        }
        if (daveSittingSession === null) {
            throw new Error("dave never entered session.validators()");
        }

        // Verify session-start snapshot reflects exact paid weights derived from Bond / WeightUnit.
        const aliceSnap = await aliceApi.query.validator.sessionValidators(alice.address);
        const daveSnap = await aliceApi.query.validator.sessionValidators(dave.address);
        if (aliceSnap.isNone || daveSnap.isNone) {
            throw new Error("session validator snapshots missing for alice or dave");
        }
        const expectedAliceWeight = aliceBond / weightUnit;
        const expectedDaveWeight = daveBond / weightUnit;
        const aliceWeight = aliceSnap.unwrap().paidWeight.toBigInt();
        const daveWeight = daveSnap.unwrap().paidWeight.toBigInt();
        console.log("📜", `session ${daveSittingSession} paid weights: alice=${aliceWeight}, dave=${daveWeight}`);
        if (aliceWeight !== expectedAliceWeight || daveWeight !== expectedDaveWeight) {
            throw new Error(
                `expected paid weights ${expectedAliceWeight} and ${expectedDaveWeight}, got alice=${aliceWeight} dave=${daveWeight}`,
            );
        }

        // Verify live GRANDPA authority list uses proportional weights matching the snapshot.
        const rawAuth = await aliceApi.rpc.state.call("GrandpaApi_grandpa_authorities", "0x");
        const authList = aliceApi.registry.createType("AuthorityList", rawAuth);
        const weights = new Map(authList.map(([id, weight]) => [id.toHex(), weight.toBigInt()]));
        const liveAlice = weights.get(aliceSnap.unwrap().grandpaId.toHex());
        const liveDave = weights.get(daveSnap.unwrap().grandpaId.toHex());
        if (authList.length !== 2 || liveAlice !== expectedAliceWeight || liveDave !== expectedDaveWeight) {
            throw new Error(
                `expected live GRANDPA weights Alice=${expectedAliceWeight}, Dave=${expectedDaveWeight}, got Alice=${liveAlice}, Dave=${liveDave} across ${authList.length} authorities`,
            );
        }

        // 4. Let the session with both Alice and Dave finish so both execute GRANDPA votes
        //    and staggered state challenges, then collect proportional rewards.
        const sessionStartBlock = (await aliceApi.query.validator.currentSessionSnapshot())
            .unwrap()
            .startBlock.toNumber();
        if (sessionStartBlock > bobUnlockBlock) {
            throw new Error(
                `cannot verify premature-refund hold: dave entered at #${sessionStartBlock} after bobUnlockBlock=#${bobUnlockBlock}`,
            );
        }
        // Query historical state at `sessionStartBlock` (not latest head) so Bob must still be held.
        const holdHash = await aliceApi.rpc.chain.getBlockHash(sessionStartBlock);
        const holdApi = await aliceApi.at(holdHash);
        const bobHeldBeforeRefund = await holdApi.query.validator.validatorBonds(bob.address);
        if (bobHeldBeforeRefund.isNone) {
            throw new Error(
                `bob unbonding refunded prematurely at #${sessionStartBlock} before finality reached #${bobUnlockBlock}`,
            );
        }
        let nextSession = daveSittingSession;
        let postRotationBlock = (await aliceApi.rpc.chain.getHeader()).number.toNumber();
        for (let step = 0; step < 3; step += 1) {
            nextSession = await waitForSessionRotations(aliceApi, 1);
            postRotationBlock = (await aliceApi.rpc.chain.getHeader()).number.toNumber();
            if (
                postRotationBlock >= bobUnlockBlock &&
                (await aliceApi.query.validator.validatorBonds(bob.address)).isNone
            ) {
                break;
            }
        }
        await waitFinalizedAt(eveApi, postRotationBlock);

        const scanStartBlock = Math.max(1, daveLockBlock);
        const summary = await scanEventsRange(aliceApi, scanStartBlock, postRotationBlock);
        console.log(
            "📜",
            `scanned #${scanStartBlock}..#${postRotationBlock}, anchors=${summary.anchored.length}, stateProofs=${summary.stateProofs.length}, distributed=${summary.distributed.length}, unbonding=${summary.unbonding.length}, refunded=${summary.refunded.length}`,
        );

        const bobScheduled = summary.unbonding.find(
            (u) => addressHex(u.who) === addressHex(bob.address) && u.amount === bobBond,
        );
        if (!bobScheduled) {
            throw new Error("missing UnbondingScheduled event for bob");
        }
        const bobRefunded = summary.refunded.find(
            (r) => addressHex(r.who) === addressHex(bob.address) && r.amount === bobBond,
        );
        if (!bobRefunded) {
            throw new Error(`missing BondRefunded event for bob after #${bobUnlockBlock}`);
        }
        const bobBondAfterRefund = await aliceApi.query.validator.validatorBonds(bob.address);
        if (bobBondAfterRefund.isSome) {
            throw new Error("expected bob ValidatorBonds entry to be cleared after BondRefunded");
        }
        const escrowAfterRefund = (await aliceApi.query.validator.totalBondedEscrow()).toBigInt();
        if (escrowAfterRefund !== aliceBond + daveBond) {
            throw new Error(
                `expected TotalBondedEscrow=${aliceBond + daveBond} after bob refund, got ${escrowAfterRefund}`,
            );
        }

        if (summary.anchored.length === 0) {
            throw new Error("no FinalityAnchored events recorded by grandpa-reporter");
        }
        const daveProofs = summary.stateProofs.filter(
            (p) => p.sessionIndex === daveSittingSession && addressHex(p.who) === addressHex(dave.address),
        );
        const aliceProofs = summary.stateProofs.filter(
            (p) => p.sessionIndex === daveSittingSession && addressHex(p.who) === addressHex(alice.address),
        );
        console.log(
            "📜",
            `session ${daveSittingSession} state proofs: alice=${aliceProofs.length}, dave=${daveProofs.length}`,
        );
        if (aliceProofs.length < 2 || daveProofs.length < 2) {
            throw new Error(`expected 2 state proofs each in session ${daveSittingSession}, got alice=${aliceProofs.length} dave=${daveProofs.length}`);
        }

        const payoutEvt = summary.distributed.find((d) => d.sessionIndex === daveSittingSession);
        if (!payoutEvt || payoutEvt.totalPaid <= 0n) {
            throw new Error(`expected positive SessionRewardsDistributed for session ${daveSittingSession}`);
        }

        // Inspect actual balances.Transfer payouts from RewardPot in the session end block.
        const rewardPotHex = addressHex(aliceApi.consts.validator.rewardPot.toString());
        const endHash = await aliceApi.rpc.chain.getBlockHash(payoutEvt.block);
        const endApi = await aliceApi.at(endHash);
        const endEvents = await endApi.query.system.events();
        let alicePaid = 0n;
        let davePaid = 0n;
        for (const { event } of endEvents) {
            if (event.section === "balances" && event.method === "Transfer") {
                const [from, to, amt] = event.data;
                if (addressHex(from.toString()) !== rewardPotHex) continue;
                const toHex = addressHex(to.toString());
                if (toHex === addressHex(alice.address)) alicePaid += amt.toBigInt();
                if (toHex === addressHex(dave.address)) davePaid += amt.toBigInt();
            }
        }
        console.log(
            "📜",
            `session ${daveSittingSession} (#${sessionStartBlock}..#${payoutEvt.block}) payouts: alice=${alicePaid}, dave=${davePaid}`,
        );
        if (alicePaid <= 0n || davePaid <= 0n) {
            throw new Error(`expected both alice and dave payouts > 0, got alice=${alicePaid} dave=${davePaid}`);
        }
        if (alicePaid + davePaid !== payoutEvt.totalPaid) {
            throw new Error(
                `payout transfers (${alicePaid + davePaid}) diverged from SessionRewardsDistributed.totalPaid (${payoutEvt.totalPaid})`,
            );
        }
        const ratioDiff = davePaid >= alicePaid * 2n ? davePaid - alicePaid * 2n : alicePaid * 2n - davePaid;
        if (ratioDiff > 2n) {
            throw new Error(`expected 2:1 proportional payout, got alice=${alicePaid} dave=${davePaid}`);
        }

        // 5. Dave requests exit while sitting, completes departure across two rotations,
        //    schedules unbonding on actual departure, and receives full bond refund after unlock.
        await submitExtrinsic(daveApi, dave, daveApi.tx.validator.requestExit());
        const exitBlock = (await daveApi.rpc.chain.getHeader()).number.toNumber();
        await waitFinalizedAt(aliceApi, exitBlock);
        const daveFreeAfterExit = (await aliceApi.query.system.account(dave.address)).data.free.toBigInt();
        const daveBondAfterExit = await aliceApi.query.validator.validatorBonds(dave.address);
        if (
            daveBondAfterExit.isNone ||
            !daveBondAfterExit.unwrap().status.isExitRequested ||
            daveBondAfterExit.unwrap().unlockBlock.isSome
        ) {
            throw new Error("expected sitting dave bond to be ExitRequested with unlockBlock still None");
        }
        const escrowAfterExit = (await aliceApi.query.validator.totalBondedEscrow()).toBigInt();
        if (escrowAfterExit !== aliceBond + daveBond) {
            throw new Error(`expected escrow unchanged during exit tail got ${escrowAfterExit}`);
        }
        console.log("📜", `dave requested exit in session ${nextSession}; bond status=ExitRequested, escrow intact`);

        let daveDepartedSession = null;
        for (let step = 0; step < 3; step += 1) {
            const cur = await waitForSessionRotations(aliceApi, 1);
            const stillSitting = await sessionContainsValidator(aliceApi, dave.address);
            console.log("📜", `rotated to session ${cur}, dave sitting=${stillSitting}`);
            if (!stillSitting) {
                daveDepartedSession = cur;
                break;
            }
        }
        if (daveDepartedSession === null) {
            throw new Error("dave never departed session.validators() after requestExit");
        }

        const daveScheduledBond = await aliceApi.query.validator.validatorBonds(dave.address);
        if (
            daveScheduledBond.isNone ||
            !daveScheduledBond.unwrap().status.isExitRequested ||
            daveScheduledBond.unwrap().unlockBlock.isNone
        ) {
            throw new Error("expected dave departure to set unlockBlock on ValidatorBonds");
        }
        const daveUnlockBlock = daveScheduledBond.unwrap().unlockBlock.unwrap().toNumber();
        console.log("📜", `dave departed in session ${daveDepartedSession}, unlockBlock=#${daveUnlockBlock}`);

        let postDaveRefundBlock = (await aliceApi.rpc.chain.getHeader()).number.toNumber();
        for (let step = 0; step < 3; step += 1) {
            await waitFinalizedAt(aliceApi, Math.max(postDaveRefundBlock, daveUnlockBlock));
            await waitForSessionRotations(aliceApi, 1);
            postDaveRefundBlock = (await aliceApi.rpc.chain.getHeader()).number.toNumber();
            await waitFinalizedAt(eveApi, postDaveRefundBlock);
            const maybeCleared = await aliceApi.query.validator.validatorBonds(dave.address);
            if (maybeCleared.isNone) break;
        }

        const daveSummary = await scanEventsRange(aliceApi, exitBlock, postDaveRefundBlock);
        const daveScheduledEvt = daveSummary.unbonding.find(
            (u) => addressHex(u.who) === addressHex(dave.address) && u.amount === daveBond,
        );
        if (!daveScheduledEvt) {
            throw new Error("missing UnbondingScheduled event for sitting exit dave");
        }
        const daveRefundedEvt = daveSummary.refunded.find(
            (r) => addressHex(r.who) === addressHex(dave.address) && r.amount === daveBond,
        );
        if (!daveRefundedEvt) {
            throw new Error(`missing BondRefunded event for dave after #${daveUnlockBlock}`);
        }
        const daveBondCleared = await aliceApi.query.validator.validatorBonds(dave.address);
        if (daveBondCleared.isSome) {
            throw new Error("expected dave ValidatorBonds entry to be cleared after BondRefunded");
        }
        const daveFreeAfterRefund = (await aliceApi.query.system.account(dave.address)).data.free.toBigInt();
        if (daveFreeAfterRefund - daveFreeAfterExit !== daveBond) {
            throw new Error(
                `expected dave free balance increase ${daveBond}, got ${daveFreeAfterRefund - daveFreeAfterExit}`,
            );
        }
        const finalEscrow = (await aliceApi.query.validator.totalBondedEscrow()).toBigInt();
        if (finalEscrow !== aliceBond) {
            throw new Error(`expected final TotalBondedEscrow=${aliceBond}, got ${finalEscrow}`);
        }
        console.log("📜", `all escrow, weighted GRANDPA, state challenge, reward, and sitting refund checks passed`);
        return 1;
    } catch (e) {
        console.error("📜", `FAIL: ${e.message}`);
        return 0;
    } finally {
        await aliceApi?.disconnect().catch(() => {});
        await bobApi?.disconnect().catch(() => {});
        await daveApi?.disconnect().catch(() => {});
        await eveApi?.disconnect().catch(() => {});
    }
}

module.exports = { run };
