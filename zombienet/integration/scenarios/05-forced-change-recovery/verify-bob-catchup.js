// After Bob is resumed following consecutive ForcedChange recovery, verifies
// Bob catches up its finalized block past #100, converges to miner's active
// setId, and matches miner's canonical block hash at #100.
// Returns 1 on success, 0 on failure.
const { connect, disconnectAll, sleep, waitFinalizedAt } = require("../../js-scripts/lib");

async function run(_zombie, networkInfo, _args) {
    let minerApi = null;
    let bobApi = null;
    try {
        minerApi = await connect(networkInfo, "miner");
        bobApi = await connect(networkInfo, "bob");

        await waitFinalizedAt(bobApi, 100);
        let bobSet = 0;
        let minerSet = 0;
        for (let i = 0; i < 30; i += 1) {
            [bobSet, minerSet] = await Promise.all([
                bobApi.rpc.grandpa.roundState().then((s) => s.setId.toNumber()),
                minerApi.rpc.grandpa.roundState().then((s) => s.setId.toNumber()),
            ]);
            if (bobSet >= 2 && bobSet === minerSet) break;
            await sleep(1_000);
        }
        if (bobSet !== minerSet || bobSet < 2) {
            throw new Error(`resumed Bob setId=${bobSet} did not match miner setId=${minerSet}`);
        }
        const minerHash100 = (await minerApi.rpc.chain.getBlockHash(100)).toHex();
        const bobHash100 = (await bobApi.rpc.chain.getBlockHash(100)).toHex();
        if (bobHash100 !== minerHash100) {
            throw new Error(
                `resumed Bob block #100 hash ${bobHash100} diverged from miner ${minerHash100}`,
            );
        }
        console.log(
            "📜",
            `resumed Bob caught up finality past #100 on set ${bobSet} matching ${minerHash100}`,
        );
        return 1;
    } catch (e) {
        console.error("📜", `FAIL ${e.message}`);
        return 0;
    } finally {
        await disconnectAll([minerApi, bobApi]);
    }
}

module.exports = { run };
