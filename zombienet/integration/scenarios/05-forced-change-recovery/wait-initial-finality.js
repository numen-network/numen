// Waits for initial finality to reach block #6 on both miner and Alice before
// pausing Bob so both seeded forced changes start above finalized history.
// Returns 1 on success, 0 on failure.
const { connect, disconnectAll, waitFinalizedAt } = require("../../js-scripts/lib");

async function run(_zombie, networkInfo, _args) {
    let minerApi = null;
    let aliceApi = null;
    try {
        minerApi = await connect(networkInfo, "miner");
        aliceApi = await connect(networkInfo, "alice");
        for (const stallBlock of [45, 75]) {
            const agenda = await minerApi.query.scheduler.agenda(stallBlock);
            if (agenda.length === 0) {
                throw new Error(`missing seeded Scheduler::Agenda[${stallBlock}] entry`);
            }
        }
        await waitFinalizedAt(minerApi, 6);
        await waitFinalizedAt(aliceApi, 6);
        console.log(
            "📜",
            "initial finality reached #6 on miner and alice with Scheduler::Agenda[45, 75] present",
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
