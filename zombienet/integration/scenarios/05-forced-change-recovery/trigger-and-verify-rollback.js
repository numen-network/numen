// While Bob is paused, locks 2 * minBond for Alice so an unfinalized standard
// ScheduledChange lands at #30 without giving Alice >2/3 supermajority, verifies
// the first seeded Root noteStalled(2, 5) at #45 opens UnsettledForcedSet and
// enacts forced set 1 at #62 without finality settling, then raises Alice to
// 10 * minBond and verifies the second seeded Root noteStalled(2, 5) at #75
// enacts consecutive forced set 2 at #92 inside the same UnsettledForcedSet
// window with accurate enactBlock values and supersededCount >= 1.
// Returns 1 on success, 0 on failure.
const {
    connect,
    disconnectAll,
    pair,
    sleep,
    submitExtrinsic,
    waitBlockAt,
} = require("../../js-scripts/lib");

async function waitForVoterSetId(minerApi, aliceApi, expectedSetId) {
    let minerSet = -1;
    let aliceSet = -1;
    for (let i = 0; i < 20; i += 1) {
        [minerSet, aliceSet] = await Promise.all([
            minerApi.rpc.grandpa.roundState().then((s) => s.setId.toNumber()),
            aliceApi.rpc.grandpa.roundState().then((s) => s.setId.toNumber()),
        ]);
        if (minerSet === expectedSetId && aliceSet === expectedSetId) {
            return { minerSet, aliceSet };
        }
        await sleep(500);
    }
    return { minerSet, aliceSet };
}

async function verifyScheduledDispatchAt(minerApi, height) {
    const hash = await minerApi.rpc.chain.getBlockHash(height);
    const events = await (await minerApi.at(hash)).query.system.events();
    const dispatchedOk = events.some(
        ({ event }) =>
            event.section === "scheduler" &&
            event.method === "Dispatched" &&
            event.data[2].isOk,
    );
    if (!dispatchedOk) {
        throw new Error(`seeded scheduler.Dispatched at #${height} did not succeed`);
    }
}

async function verifyNoOfflineKickAt(minerApi, height) {
    const hash = await minerApi.rpc.chain.getBlockHash(height);
    const events = await (await minerApi.at(hash)).query.system.events();
    const sawKick = events.some(
        ({ event }) =>
            event.section === "validator" &&
            (event.method === "OfflineKickCircuitBreakerTriggered" ||
                event.method === "ValidatorKicked"),
    );
    if (sawKick) {
        throw new Error(`offline quality accounting fired during stalled session #${height}`);
    }
}

async function verifyPendingForcedChangeAt(minerApi, height, scheduledAt, expectedMedian) {
    const hash = await minerApi.rpc.chain.getBlockHash(height);
    const pendingOpt = await (await minerApi.at(hash)).query.grandpa.pendingChange();
    if (
        pendingOpt.isNone ||
        pendingOpt.unwrap().scheduledAt.toNumber() !== scheduledAt ||
        pendingOpt.unwrap().delay.toNumber() !== 2 ||
        pendingOpt.unwrap().forced.isNone ||
        pendingOpt.unwrap().forced.unwrap().toNumber() !== expectedMedian
    ) {
        throw new Error(`unexpected PendingChange at #${height} ${pendingOpt.toString()}`);
    }
}

async function run(_zombie, networkInfo, _args) {
    let minerApi = null;
    let aliceApi = null;
    try {
        minerApi = await connect(networkInfo, "miner");
        aliceApi = await connect(networkInfo, "alice");
        const alice = await pair("//Alice");
        const minBond = minerApi.consts.validator.minBond.toBigInt();

        await submitExtrinsic(minerApi, alice, minerApi.tx.validator.lock(minBond * 2n));
        await waitBlockAt(minerApi, 31);
        await waitBlockAt(aliceApi, 31);
        const setAt31 = (await minerApi.query.grandpa.currentSetId()).toNumber();
        const minerSetAt31 = (await minerApi.rpc.grandpa.roundState()).setId.toNumber();
        const aliceSetAt31 = (await aliceApi.rpc.grandpa.roundState()).setId.toNumber();
        const unfinSet1At31 = await minerApi.query.validator.grandpaAuthoritySets(1);
        if (
            setAt31 !== 1 ||
            minerSetAt31 !== 0 ||
            aliceSetAt31 !== 0 ||
            unfinSet1At31.isNone ||
            unfinSet1At31.unwrap().isForced.isTrue ||
            unfinSet1At31.unwrap().effectiveBlock.toNumber() !== 30 ||
            unfinSet1At31.unwrap().enactBlock.toNumber() !== 30
        ) {
            throw new Error(
                `unexpected #31 state currentSetId=${setAt31}, minerSet=${minerSetAt31}, aliceSet=${aliceSetAt31}, set1=${unfinSet1At31.toString()}`,
            );
        }

        await waitBlockAt(minerApi, 46);
        await verifyScheduledDispatchAt(minerApi, 45);
        if ((await minerApi.query.grandpa.stalled()).isNone) {
            throw new Error("expected grandpa.stalled to be set after #45");
        }

        await waitBlockAt(minerApi, 61);
        const h59 = await minerApi.rpc.chain.getBlockHash(59);
        const anchoredAt59 = await (await minerApi.at(h59)).query.validator.anchoredFinality();
        const expectedMedian1 = Math.max(5, anchoredAt59.blockNumber.toNumber());
        await verifyPendingForcedChangeAt(minerApi, 61, 60, expectedMedian1);

        await waitBlockAt(minerApi, 63);
        await waitBlockAt(aliceApi, 63);
        const h62 = await minerApi.rpc.chain.getBlockHash(62);
        const api62 = await minerApi.at(h62);
        if ((await api62.query.grandpa.pendingChange()).isSome) {
            throw new Error("expected PendingChange cleared at #62");
        }
        const hash63 = await minerApi.rpc.chain.getBlockHash(63);
        const api63 = await minerApi.at(hash63);
        const setAt63 = (await api63.query.grandpa.currentSetId()).toNumber();
        const { minerSet: minerSetAt63, aliceSet: aliceSetAt63 } = await waitForVoterSetId(
            minerApi,
            aliceApi,
            1,
        );
        const set0At63 = await api63.query.validator.grandpaAuthoritySets(0);
        const set1At63 = await api63.query.validator.grandpaAuthoritySets(1);
        const set2At63 = await api63.query.validator.grandpaAuthoritySets(2);
        const setIdSession2At63 = await api63.query.grandpa.setIdSession(2);
        const unsettledAt63 = await api63.query.validator.unsettledForcedSet();
        const superseded0At63 = await api63.query.validator.supersededGrandpaSets(0);
        await verifyNoOfflineKickAt(minerApi, 60);

        if (setAt63 !== 1 || minerSetAt63 !== 1 || aliceSetAt63 !== 1) {
            throw new Error(
                `set ID desync at #63 onChain=${setAt63}, miner=${minerSetAt63}, alice=${aliceSetAt63}`,
            );
        }
        if (
            set0At63.isNone ||
            set0At63.unwrap().endBlock.isNone ||
            set0At63.unwrap().endBlock.unwrap().toNumber() !== 30
        ) {
            throw new Error(
                `unexpected GrandpaAuthoritySets(0) at #63 ${set0At63.toString()}, expected endBlock=30`,
            );
        }
        if (
            set1At63.isNone ||
            !set1At63.unwrap().isForced.isTrue ||
            set1At63.unwrap().effectiveBlock.toNumber() !== expectedMedian1 ||
            set1At63.unwrap().enactBlock.toNumber() !== 62 ||
            set1At63.unwrap().endBlock.isSome ||
            set2At63.isSome ||
            setIdSession2At63.isSome
        ) {
            throw new Error(
                `unexpected forced set 1 metadata at #63 set1=${set1At63.toString()}, set2=${set2At63.toString()}`,
            );
        }
        if (
            unsettledAt63.isNone ||
            unsettledAt63.unwrap().firstForcedSetId.toNumber() !== 1 ||
            unsettledAt63.unwrap().enactBlock.toNumber() !== 62 ||
            unsettledAt63.unwrap().supersededCount.toNumber() < 1 ||
            superseded0At63.isNone ||
            superseded0At63.unwrap().record.effectiveBlock.toNumber() !== 30
        ) {
            throw new Error(
                `unexpected UnsettledForcedSet at #63 win=${unsettledAt63.toString()}, sup0=${superseded0At63.toString()}`,
            );
        }

        await submitExtrinsic(minerApi, alice, minerApi.tx.validator.lock(minBond * 8n));
        await waitBlockAt(minerApi, 76);
        await verifyScheduledDispatchAt(minerApi, 75);
        const h76 = await minerApi.rpc.chain.getBlockHash(76);
        const api76 = await minerApi.at(h76);
        if ((await api76.query.grandpa.stalled()).isNone) {
            throw new Error("expected grandpa.stalled to be set at #76");
        }
        if ((await api76.query.validator.unsettledForcedSet()).isNone) {
            throw new Error("expected UnsettledForcedSet to remain open before second forced change");
        }

        await waitBlockAt(minerApi, 91);
        const h89 = await minerApi.rpc.chain.getBlockHash(89);
        const anchoredAt89 = await (await minerApi.at(h89)).query.validator.anchoredFinality();
        const expectedMedian2 = Math.max(
            5,
            anchoredAt89.blockNumber.toNumber(),
            expectedMedian1,
        );
        await verifyPendingForcedChangeAt(minerApi, 91, 90, expectedMedian2);

        await waitBlockAt(minerApi, 93);
        await waitBlockAt(aliceApi, 93);
        await verifyNoOfflineKickAt(minerApi, 90);
        const h92 = await minerApi.rpc.chain.getBlockHash(92);
        const api92 = await minerApi.at(h92);
        if ((await api92.query.grandpa.pendingChange()).isSome) {
            throw new Error("expected PendingChange cleared at #92");
        }
        const setAt92 = (await api92.query.grandpa.currentSetId()).toNumber();
        const set0At92 = await api92.query.validator.grandpaAuthoritySets(0);
        const set1At92 = await api92.query.validator.grandpaAuthoritySets(1);
        const set2At92 = await api92.query.validator.grandpaAuthoritySets(2);
        const unsettledAt92 = await api92.query.validator.unsettledForcedSet();
        const { minerSet: minerSetAt93, aliceSet: aliceSetAt93 } = await waitForVoterSetId(
            minerApi,
            aliceApi,
            2,
        );

        if (setAt92 !== 2 || minerSetAt93 !== 2 || aliceSetAt93 !== 2) {
            throw new Error(
                `set ID desync after second forced change onChain=${setAt92}, miner=${minerSetAt93}, alice=${aliceSetAt93}`,
            );
        }
        if (
            set0At92.isNone ||
            set0At92.unwrap().endBlock.isNone ||
            set0At92.unwrap().endBlock.unwrap().toNumber() !== 30
        ) {
            throw new Error(`unexpected GrandpaAuthoritySets(0) at #92 ${set0At92.toString()}`);
        }
        if (
            set1At92.isNone ||
            !set1At92.unwrap().isForced.isTrue ||
            set1At92.unwrap().effectiveBlock.toNumber() !== expectedMedian1 ||
            set1At92.unwrap().enactBlock.toNumber() !== 62 ||
            set1At92.unwrap().endBlock.isNone ||
            set1At92.unwrap().endBlock.unwrap().toNumber() !== 92
        ) {
            throw new Error(`unexpected GrandpaAuthoritySets(1) at #92 ${set1At92.toString()}`);
        }
        if (
            set2At92.isNone ||
            !set2At92.unwrap().isForced.isTrue ||
            set2At92.unwrap().effectiveBlock.toNumber() !== expectedMedian2 ||
            set2At92.unwrap().enactBlock.toNumber() !== 92 ||
            set2At92.unwrap().endBlock.isSome
        ) {
            throw new Error(`unexpected GrandpaAuthoritySets(2) at #92 ${set2At92.toString()}`);
        }
        if (
            unsettledAt92.isNone ||
            unsettledAt92.unwrap().firstForcedSetId.toNumber() !== 1 ||
            unsettledAt92.unwrap().enactBlock.toNumber() !== 92 ||
            unsettledAt92.unwrap().supersededCount.toNumber() < 1
        ) {
            throw new Error(`unexpected UnsettledForcedSet at #92 ${unsettledAt92.toString()}`);
        }

        console.log(
            "📜",
            "two consecutive forced changes at #62 and #92 recorded inside one UnsettledForcedSet window",
        );
        return 1;
    } catch (e) {
        console.error("📜", `FAIL ${e.message}`);
        return 0;
    } finally {
        await disconnectAll([minerApi, aliceApi]);
    }
}

module.exports = { run };
