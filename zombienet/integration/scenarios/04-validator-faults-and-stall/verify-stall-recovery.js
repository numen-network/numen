// Runs after Charlie resumes: verifies GRANDPA finality recovers, StalledSessions
// resets to 0, and Eve's frozen unbonding automatically refunds on the next session
// rotation with exact balance and escrow reconciliation.
// Returns 1 on success, 0 on failure.

const {
    addressHex,
    connect,
    pair,
    sleep,
    waitFinalizedAt,
    waitForSessionRotations,
} = require("../../js-scripts/lib");

async function readQualityStatus(api) {
    const raw = await api.rpc.state.call("ValidatorQualityApi_quality_status", "0x");
    const tuple = api.registry.createType("(u32, u32, u32, u64, u64, u32, u64, u64)", raw);
    return {
        sessionIndex: tuple[0].toNumber(),
        startBlock: tuple[1].toNumber(),
        lastAnchoredFinalizedBlock: tuple[2].toNumber(),
        anchoredSetId: tuple[3].toNumber(),
        anchoredRound: tuple[4].toNumber(),
        stalledSessions: tuple[5].toNumber(),
        activeSetId: tuple[6].toNumber(),
        maxActiveSetId: tuple[7].toNumber(),
    };
}

async function run(_zombie, networkInfo, _args) {
    let aliceApi = null;
    let eveApi = null;

    try {
        aliceApi = await connect(networkInfo, "alice");
        eveApi = await connect(networkInfo, "eve");
        const roles = (await eveApi.rpc.system.nodeRoles()).map((role) => role.type);
        if (!roles.includes("Full") || roles.includes("Authority")) {
            throw new Error(`expected Eve to be a Full observer, got roles [${roles.join(", ")}]`);
        }
        const eve = await pair("//Eve");
        const minBond = aliceApi.consts.validator.minBond.toBigInt();
        const eveBond = minBond * 2n;
        const expectedRemainingEscrow = minBond * 40n; // Bob(10) + Charlie(30)

        const resumeHeader = await aliceApi.rpc.chain.getHeader();
        const headAtResume = resumeHeader.number.toNumber();
        const apiAtResume = await aliceApi.at(resumeHeader.hash);
        const eveHex = addressHex(eve.address);
        const eveBondBefore = await apiAtResume.query.validator.validatorBonds(eve.address);

        let eveUnlock = null;
        let eveFreeBefore = null;
        let eveFreeAfter = null;
        let payoutBlock = null;

        if (eveBondBefore.isSome) {
            if (eveBondBefore.unwrap().unlockBlock.isNone) {
                throw new Error("expected Eve unbonding record to carry an unlockBlock at recovery start");
            }
            eveUnlock = eveBondBefore.unwrap().unlockBlock.unwrap().toNumber();
            eveFreeBefore = (await apiAtResume.query.system.account(eve.address)).data.free.toBigInt();
        } else {
            const scanFloor = Math.max(1, headAtResume - 200);
            for (let h = headAtResume; h >= scanFloor; h -= 1) {
                const hash = await aliceApi.rpc.chain.getBlockHash(h);
                const events = await (await aliceApi.at(hash)).query.system.events();
                for (const { event } of events) {
                    if (event.section !== "validator") continue;
                    if (
                        eveUnlock === null &&
                        event.method === "UnbondingScheduled" &&
                        addressHex(event.data[0].toString()) === eveHex
                    ) {
                        eveUnlock = event.data[2].toNumber();
                    } else if (
                        payoutBlock === null &&
                        event.method === "BondRefunded" &&
                        addressHex(event.data[0].toString()) === eveHex &&
                        event.data[1].toBigInt() === eveBond
                    ) {
                        payoutBlock = h;
                    }
                }
                if (eveUnlock !== null && payoutBlock !== null) break;
            }
            if (eveUnlock === null || payoutBlock === null) {
                throw new Error(
                    `Eve bond already absent at #${headAtResume} without matching UnbondingScheduled and BondRefunded events (unlock=${eveUnlock}, payout=${payoutBlock})`,
                );
            }
            const prevHash = await aliceApi.rpc.chain.getBlockHash(payoutBlock - 1);
            const payoutHash = await aliceApi.rpc.chain.getBlockHash(payoutBlock);
            eveFreeBefore = (await (await aliceApi.at(prevHash)).query.system.account(eve.address)).data.free.toBigInt();
            eveFreeAfter = (await (await aliceApi.at(payoutHash)).query.system.account(eve.address)).data.free.toBigInt();
        }

        const targetFin = Math.max(eveUnlock + 5, payoutBlock ?? 0, headAtResume);

        console.log("📜", `waiting for finality recovery to #${targetFin} on alice and observer eve`);
        await waitFinalizedAt(aliceApi, targetFin);
        await waitFinalizedAt(eveApi, targetFin);

        let qs = null;
        for (let attempt = 0; attempt < 40; attempt += 1) {
            qs = await readQualityStatus(aliceApi);
            if (qs.stalledSessions === 0 && qs.lastAnchoredFinalizedBlock >= eveUnlock) break;
            await sleep(3_000);
        }
        console.log("📜", `post-recovery quality_status=${JSON.stringify(qs)}`);
        if (!qs || qs.stalledSessions !== 0) {
            throw new Error(`StalledSessions did not reset to 0 after recovery ${JSON.stringify(qs)}`);
        }
        if (qs.lastAnchoredFinalizedBlock < eveUnlock) {
            throw new Error(
                `LastAnchoredFinalizedBlock #${qs.lastAnchoredFinalizedBlock} did not pass eveUnlock #${eveUnlock}`,
            );
        }

        const sessionPeriod = aliceApi.consts.validator.sessionPeriod.toNumber();
        if (payoutBlock === null) {
            for (let step = 0; step < 3; step += 1) {
                if ((await aliceApi.query.validator.validatorBonds(eve.address)).isNone) break;
                await waitForSessionRotations(aliceApi, 1);
            }

            const headAfterPayout = (await aliceApi.rpc.chain.getHeader()).number.toNumber();
            const firstBoundary = Math.ceil((headAtResume + 1) / sessionPeriod) * sessionPeriod;
            for (let b = firstBoundary; b <= headAfterPayout; b += sessionPeriod) {
                const hash = await aliceApi.rpc.chain.getBlockHash(b);
                const apiAt = await aliceApi.at(hash);
                const events = await apiAt.query.system.events();
                const sawRefund = events.some(
                    ({ event }) =>
                        event.section === "validator" &&
                        event.method === "BondRefunded" &&
                        addressHex(event.data[0].toString()) === eveHex &&
                        event.data[1].toBigInt() === eveBond,
                );
                if (sawRefund) {
                    payoutBlock = b;
                    break;
                }
            }
            if (payoutBlock === null) {
                throw new Error(
                    `missing BondRefunded event for Eve on session boundaries #${firstBoundary}..#${headAfterPayout}`,
                );
            }
        } else if (payoutBlock < eveUnlock) {
            throw new Error(
                `Eve BondRefunded at #${payoutBlock} before unlockBlock #${eveUnlock}`,
            );
        }
        await waitFinalizedAt(eveApi, payoutBlock);

        const eveBondAfter = await aliceApi.query.validator.validatorBonds(eve.address);
        if (eveBondAfter.isSome) {
            throw new Error("expected Eve bond record to be cleared after recovery refund");
        }
        if (eveFreeAfter === null) {
            eveFreeAfter = (await aliceApi.query.system.account(eve.address)).data.free.toBigInt();
        }
        if (eveFreeAfter - eveFreeBefore !== eveBond) {
            throw new Error(
                `expected Eve free balance delta ${eveBond}, got ${eveFreeAfter - eveFreeBefore}`,
            );
        }

        const finalEscrow = (await aliceApi.query.validator.totalBondedEscrow()).toBigInt();
        if (finalEscrow !== expectedRemainingEscrow) {
            throw new Error(
                `expected final TotalBondedEscrow=${expectedRemainingEscrow}, got ${finalEscrow}`,
            );
        }

        console.log("📜", `recovery checks passed (StalledSessions=0, Eve refunded ${eveBond} at #${payoutBlock}, escrow=${finalEscrow})`);
        return 1;
    } catch (e) {
        console.error("📜", `FAIL: ${e.message}`);
        return 0;
    } finally {
        await aliceApi?.disconnect().catch(() => {});
        await eveApi?.disconnect().catch(() => {});
    }
}

module.exports = { run };
