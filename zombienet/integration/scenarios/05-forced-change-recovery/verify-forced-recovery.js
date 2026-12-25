// With Bob still paused, verifies Alice's 10/11 weighted supermajority in
// consecutive forced set 2 restores finality, advances the anchor past #92,
// settles UnsettledForcedSet to None, archives the un-enacted #30 standard set
// into DiscardedGrandpaSets(1), resets StalledSessions to 0, and pays Alice
// session rewards at block #120.
// Returns 1 on success, 0 on failure.
const { connect, disconnectAll, pair, sleep, waitBlockAt, waitFinalizedAt } = require("../../js-scripts/lib");

async function run(_zombie, networkInfo, _args) {
    let minerApi = null;
    let aliceApi = null;
    try {
        minerApi = await connect(networkInfo, "miner");
        aliceApi = await connect(networkInfo, "alice");
        const alice = await pair("//Alice");
        const aliceBefore = (await minerApi.query.system.account(alice.address)).data.free.toBigInt();

        await waitFinalizedAt(minerApi, 100);
        await waitFinalizedAt(aliceApi, 100);
        let anchored = null;
        for (let i = 0; i < 60; i += 1) {
            const af = await minerApi.query.validator.anchoredFinality();
            const lastBlk = af.blockNumber.toNumber();
            const lastSet = af.setId.toNumber();
            const stalled = (await minerApi.query.validator.stalledSessions()).toNumber();
            const currentSet = (await minerApi.query.grandpa.currentSetId()).toNumber();
            const minerSet = (await minerApi.rpc.grandpa.roundState()).setId.toNumber();
            const aliceSet = (await aliceApi.rpc.grandpa.roundState()).setId.toNumber();
            const unsettled = await minerApi.query.validator.unsettledForcedSet();
            anchored = {
                lastBlk,
                lastSet,
                stalled,
                currentSet,
                minerSet,
                aliceSet,
                unsettledIsNone: unsettled.isNone,
            };
            if (
                lastBlk >= 92 &&
                lastSet === 2 &&
                stalled === 0 &&
                currentSet === 2 &&
                minerSet === 2 &&
                aliceSet === 2 &&
                unsettled.isNone
            ) {
                break;
            }
            await sleep(2_000);
        }
        if (
            !anchored ||
            anchored.lastBlk < 92 ||
            anchored.lastSet !== 2 ||
            anchored.stalled !== 0 ||
            anchored.currentSet !== 2 ||
            anchored.minerSet !== 2 ||
            anchored.aliceSet !== 2 ||
            !anchored.unsettledIsNone
        ) {
            throw new Error(`forced-change recovery did not settle ${JSON.stringify(anchored)}`);
        }

        const superseded0 = await minerApi.query.validator.supersededGrandpaSets(0);
        const discarded1 = await minerApi.query.validator.discardedGrandpaSets(1);
        if (
            superseded0.isSome ||
            discarded1.length !== 1 ||
            discarded1[0].record.isForced.isTrue ||
            discarded1[0].record.effectiveBlock.toNumber() !== 30 ||
            discarded1[0].record.enactBlock.toNumber() !== 30
        ) {
            throw new Error(
                `unexpected post-settlement archive sup0=${superseded0.toString()}, discarded1=${discarded1.toString()}`,
            );
        }

        await waitBlockAt(minerApi, 121);
        const h120 = await minerApi.rpc.chain.getBlockHash(120);
        const ev120 = await (await minerApi.at(h120)).query.system.events();
        const distributed = ev120.some(
            ({ event }) =>
                event.section === "validator" && event.method === "SessionRewardsDistributed",
        );
        const aliceAfter = (await minerApi.query.system.account(alice.address)).data.free.toBigInt();
        if (!distributed || aliceAfter <= aliceBefore) {
            throw new Error(
                `expected Alice reward payout at #120 (distributed=${distributed}, delta=${aliceAfter - aliceBefore})`,
            );
        }
        console.log(
            "📜",
            `consecutive forced-change recovery settled anchored=#${anchored.lastBlk}@set${anchored.lastSet}, discardedSet1=1, aliceRewardDelta=${aliceAfter - aliceBefore}`,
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
