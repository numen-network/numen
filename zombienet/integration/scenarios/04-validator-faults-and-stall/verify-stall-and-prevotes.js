// Runs while heavy-weight Charlie (30/42) is paused: verifies finality stalls,
// 100% of the stalled session's RewardPot routes to Treasury, Eve's unbonding
// stays frozen past unlockBlock, continuously online surviving validators (Alice
// and Bob) automatically submit StallPrevote across two consecutive stalled
// sessions without txpool hash collision, stale pre-stall prevotes are rejected,
// mid-cooldown upgrades are rejected, and an upgrade submitted one block before
// the cooldown expires is admitted without a ban and auto-lands once it elapses.
// Returns 1 on success, 0 on failure.

const {
    connect,
    finalizedNumber,
    pair,
    sleep,
    waitBlockAt,
    waitForSessionRotations,
} = require("../../js-scripts/lib");
const { Keyring } = require("@polkadot/keyring");
const { cryptoWaitReady } = require("@polkadot/util-crypto");
const { bnToU8a, hexToU8a, u8aConcat, u8aToHex } = require("@polkadot/util");

// Matches `pallet_validator::STALL_PREVOTE_UPDATE_COOLDOWN`.
const STALL_PREVOTE_UPDATE_COOLDOWN = 10;

function signPrevote(edPair, targetHashHex, targetNumber, round, setId) {
    const payload = u8aConcat(
        new Uint8Array([0]),
        hexToU8a(targetHashHex),
        bnToU8a(targetNumber, { bitLength: 32, isLe: true }),
        bnToU8a(BigInt(round), { bitLength: 64, isLe: true }),
        bnToU8a(BigInt(setId), { bitLength: 64, isLe: true }),
    );
    return u8aToHex(edPair.sign(payload));
}

async function readLastAnchoredRound(api) {
    const raw = await api.rpc.state.call("ValidatorQualityApi_quality_status", "0x");
    const tuple = api.registry.createType("(u32, u32, u32, u64, u64, u32, u64, u64)", raw);
    return { setId: tuple[3].toNumber(), round: tuple[4].toNumber() };
}

async function waitForPrevote(api, sessionIndex, address) {
    let prevote = null;
    for (let attempt = 0; attempt < 120; attempt += 1) {
        prevote = await api.query.validator.stallPrevotes(sessionIndex, address);
        if (prevote.isSome) break;
        await sleep(1_000);
    }
    return prevote;
}

async function run(_zombie, networkInfo, _args) {
    let aliceApi = null;
    let minerApi = null;

    try {
        aliceApi = await connect(networkInfo, "alice");
        minerApi = await connect(networkInfo, "miner");
        await cryptoWaitReady();
        const aliceEd = new Keyring({ type: "ed25519" }).addFromUri("//Alice");
        const alice = await pair("//Alice");
        const bob = await pair("//Bob");
        const charlie = await pair("//Charlie");
        const eve = await pair("//Eve");

        const startSession = (await aliceApi.query.session.currentIndex()).toNumber();
        const finAtStart = await finalizedNumber(aliceApi);
        const eveBondStart = await aliceApi.query.validator.validatorBonds(eve.address);
        if (eveBondStart.isNone || eveBondStart.unwrap().unlockBlock.isNone) {
            throw new Error("expected Eve to hold an active unbonding record before stall");
        }
        const eveUnlock = eveBondStart.unwrap().unlockBlock.unwrap().toNumber();
        console.log(
            "📜",
            `stall phase started in session ${startSession}, fin=#${finAtStart}, eveUnlock=#${eveUnlock}`,
        );

        // Wait across two rotations so at least one complete session passes with zero finality progress.
        const stalledSession = await waitForSessionRotations(aliceApi, 2);
        const sessionPeriod = aliceApi.consts.validator.sessionPeriod.toNumber();
        const stallEndBlock = stalledSession * sessionPeriod;
        await waitBlockAt(aliceApi, stallEndBlock + 2);

        const curBest = (await aliceApi.rpc.chain.getHeader()).number.toNumber();
        const finDuringStall = await finalizedNumber(aliceApi);
        const stalledCount = (await aliceApi.query.validator.stalledSessions()).toNumber();
        const anchored = await readLastAnchoredRound(aliceApi);
        const anchoredState = await aliceApi.query.validator.anchoredFinality();
        const lastAnchoredBlock = anchoredState.blockNumber.toNumber();
        console.log(
            "📜",
            `session ${stalledSession} at #${curBest}: fin=#${finDuringStall} (was #${finAtStart}), StalledSessions=${stalledCount}, anchored=(#${lastAnchoredBlock}, set=${anchored.setId}, round=${anchored.round})`,
        );

        if (finDuringStall > finAtStart + 2) {
            throw new Error(
                `finality advanced unexpectedly while Charlie paused: #${finAtStart} -> #${finDuringStall}`,
            );
        }
        if (stalledCount < 1) {
            throw new Error(`expected StalledSessions >= 1, got ${stalledCount}`);
        }

        // Verify 100% RewardPot went to Treasury at the stalled session boundary.
        const previousHash = await aliceApi.rpc.chain.getBlockHash(stallEndBlock - 1);
        const previousApi = await aliceApi.at(previousHash);
        const rewardPot = previousApi.consts.validator.rewardPot.toString();
        const potBalance = (await previousApi.query.system.account(rewardPot)).data.free.toBigInt();
        const distributable = potBalance - previousApi.consts.balances.existentialDeposit.toBigInt();
        const endedSession = stalledSession - 1;
        const endHash = await aliceApi.rpc.chain.getBlockHash(stallEndBlock);
        const endApi = await aliceApi.at(endHash);
        const endEvents = await endApi.query.system.events();
        const unallocatedEvt = endEvents.find(
            ({ event }) => event.section === "validator" && event.method === "UnallocatedRewardsToTreasury",
        );
        const sawDistributed = endEvents.some(
            ({ event }) => event.section === "validator" && event.method === "SessionRewardsDistributed",
        );
        const eventSession = unallocatedEvt?.event.data[0].toNumber();
        const unallocatedAmount = unallocatedEvt?.event.data[1].toBigInt();
        if (distributable <= 0n || eventSession !== endedSession || unallocatedAmount !== distributable || sawDistributed) {
            throw new Error(
                `expected UnallocatedRewardsToTreasury(${endedSession}, ${distributable}) at #${stallEndBlock}, got (${eventSession}, ${unallocatedAmount}), distributed=${sawDistributed}`,
            );
        }

        // Verify Eve's unbonding remained frozen across the session boundary past unlockBlock.
        if (curBest <= eveUnlock) {
            throw new Error(`expected best #${curBest} > eveUnlock #${eveUnlock}`);
        }
        const eveBondStalled = await aliceApi.query.validator.validatorBonds(eve.address);
        if (eveBondStalled.isNone) {
            throw new Error(`Eve bond refunded during finality stall despite fin=#${finDuringStall} < #${eveUnlock}`);
        }

        // Verify equal-round duplicate is rejected as stale, while a strictly newer upgrade
        // submitted during cooldown is admitted to the pool without a peer ban, stays held out
        // of blocks before cooldown unlock, and auto-lands once the cooldown elapses.
        const verifyCooldownUpgrade = async (targetSession, baseRec) => {
            const r1At = baseRec.recordedAt.toNumber();
            const r1Round = baseRec.round.toNumber();
            const r1Set = baseRec.setId.toNumber();
            const r1Target = baseRec.targetNumber.toNumber();
            const r1Hash = (await aliceApi.rpc.chain.getBlockHash(r1Target)).toHex();
            const upgradeRound = r1Round + 10_000;
            const nextSessionStart = (targetSession + 1) * sessionPeriod;

            await waitBlockAt(minerApi, r1At);
            // Distinct target hash bypasses unfinalized txpool hash dedup so validate_unsigned runs.
            const nonCanonicalDupHash =
                r1Hash.toLowerCase() === "0x" + "11".repeat(32)
                    ? "0x" + "22".repeat(32)
                    : "0x" + "11".repeat(32);
            const dupTx = minerApi.tx.validator.submitStallPrevote(
                {
                    sessionIndex: targetSession,
                    setId: r1Set,
                    round: r1Round,
                    targetHash: nonCanonicalDupHash,
                    targetNumber: r1Target,
                },
                signPrevote(aliceEd, nonCanonicalDupHash, r1Target, r1Round, r1Set),
                u8aToHex(aliceEd.publicKey),
            );
            let dupErr = null;
            try {
                await minerApi.rpc.author.submitExtrinsic(dupTx.toHex());
            } catch (err) {
                dupErr = err;
            }
            if (!dupErr) {
                throw new Error("duplicate equal-round stall prevote was unexpectedly accepted");
            }
            const dupMsg = [dupErr.code, dupErr.message, dupErr.data]
                .filter((v) => v !== undefined && v !== null)
                .join(" ");
            if (!dupMsg.includes("1010") || !dupMsg.includes("Transaction is outdated")) {
                throw new Error(
                    `expected InvalidTransaction::Stale (1010 Transaction is outdated) for duplicate prevote, got ${dupMsg}`,
                );
            }

            const minerHead = (await minerApi.rpc.chain.getHeader()).number.toNumber();
            if (
                minerHead > r1At + STALL_PREVOTE_UPDATE_COOLDOWN - 2 ||
                r1At + STALL_PREVOTE_UPDATE_COOLDOWN + 4 >= nextSessionStart
            ) {
                return false;
            }

            const upgradeTx = minerApi.tx.validator.submitStallPrevote(
                {
                    sessionIndex: targetSession,
                    setId: r1Set,
                    round: upgradeRound,
                    targetHash: r1Hash,
                    targetNumber: r1Target,
                },
                signPrevote(aliceEd, r1Hash, r1Target, upgradeRound, r1Set),
                u8aToHex(aliceEd.publicKey),
            );
            await minerApi.rpc.author.submitExtrinsic(upgradeTx.toHex());

            const beforeCdBlock = r1At + STALL_PREVOTE_UPDATE_COOLDOWN - 1;
            await waitBlockAt(minerApi, beforeCdBlock);
            const beforeCdApi = await minerApi.at(await minerApi.rpc.chain.getBlockHash(beforeCdBlock));
            const recAt9 = (await beforeCdApi.query.validator.stallPrevotes(targetSession, alice.address)).unwrap();
            if (recAt9.round.toNumber() !== r1Round) {
                throw new Error(`upgrade landed prematurely before cooldown: ${JSON.stringify(recAt9.toJSON())}`);
            }

            await waitBlockAt(minerApi, r1At + STALL_PREVOTE_UPDATE_COOLDOWN + 4);
            const recAfterCd = (await minerApi.query.validator.stallPrevotes(targetSession, alice.address)).unwrap();
            if (
                recAfterCd.round.toNumber() !== upgradeRound ||
                recAfterCd.recordedAt.toNumber() < r1At + STALL_PREVOTE_UPDATE_COOLDOWN
            ) {
                throw new Error(`cooldown upgrade did not auto-land at >= +${STALL_PREVOTE_UPDATE_COOLDOWN}: ${JSON.stringify(recAfterCd.toJSON())}`);
            }
            console.log("📜", `mid-cooldown upgrade auto-landed at #${recAfterCd.recordedAt.toNumber()} (r1At=#${r1At}, round=${upgradeRound})`);
            return true;
        };

        // Wait for Alice first so her 10-block cooldown window is tested immediately, then verify Bob.
        const alicePrevote = await waitForPrevote(aliceApi, stalledSession, alice.address);
        if (alicePrevote.isNone) throw new Error("online Alice failed to auto-submit StallPrevote");

        const aliceRec = alicePrevote.unwrap();
        const aliceSet = aliceRec.setId.toNumber();
        if (aliceSet < anchored.setId || (aliceSet === anchored.setId && aliceRec.round.toNumber() <= anchored.round)) {
            throw new Error(`Alice StallPrevote (${aliceSet}, ${aliceRec.round.toNumber()}) did not exceed anchored (${anchored.setId}, ${anchored.round})`);
        }
        if (!aliceRec.isCanonical.isTrue) {
            throw new Error("expected canonical StallPrevote for Alice on best chain");
        }
        const expectedAliceTargetHash = (await aliceApi.rpc.chain.getBlockHash(aliceRec.targetNumber.toNumber())).toHex();
        if (aliceRec.targetHash.toHex() !== expectedAliceTargetHash) {
            throw new Error(`Alice StallPrevote targetHash ${aliceRec.targetHash.toHex()} diverged from ${expectedAliceTargetHash}`);
        }

        let verifiedCooldown = await verifyCooldownUpgrade(stalledSession, aliceRec);

        const bobPrevote = await waitForPrevote(aliceApi, stalledSession, bob.address);
        const charliePrevote = await aliceApi.query.validator.stallPrevotes(stalledSession, charlie.address);
        console.log(
            "📜",
            `StallPrevotes(session=${stalledSession}): alice=${JSON.stringify(alicePrevote.toJSON())} bob=${JSON.stringify(bobPrevote.toJSON())} charlie=${JSON.stringify(charliePrevote.toJSON())}`,
        );
        if (bobPrevote.isNone) throw new Error("online Bob failed to auto-submit StallPrevote");
        if (charliePrevote.isSome) throw new Error("paused Charlie unexpectedly recorded a StallPrevote");

        const bobRec = bobPrevote.unwrap();
        const bobSet = bobRec.setId.toNumber();
        if (bobSet < anchored.setId || (bobSet === anchored.setId && bobRec.round.toNumber() <= anchored.round)) {
            throw new Error(`Bob StallPrevote (${bobSet}, ${bobRec.round.toNumber()}) did not exceed anchored (${anchored.setId}, ${anchored.round})`);
        }
        if (!bobRec.isCanonical.isTrue) {
            throw new Error("expected canonical StallPrevote for Bob on best chain");
        }

        // Reject a stale pre-stall prevote with `InvalidVoteTarget` (`InvalidTransaction::Custom(1)`),
        // not `Stale` (duplicate record), `BadProof`, or a transport error.
        const lastAnchoredHash = (await aliceApi.rpc.chain.getBlockHash(lastAnchoredBlock)).toHex();
        const currentSessionForStale = (await minerApi.query.session.currentIndex()).toNumber();
        const staleTx = minerApi.tx.validator.submitStallPrevote(
            {
                sessionIndex: currentSessionForStale,
                setId: anchored.setId,
                round: anchored.round,
                targetHash: lastAnchoredHash,
                targetNumber: lastAnchoredBlock,
            },
            signPrevote(aliceEd, lastAnchoredHash, lastAnchoredBlock, anchored.round, anchored.setId),
            u8aToHex(aliceEd.publicKey),
        );
        let staleErr = null;
        try {
            await minerApi.rpc.author.submitExtrinsic(staleTx.toHex());
        } catch (err) {
            staleErr = err;
        }
        if (!staleErr) {
            throw new Error("stale pre-stall prevote at anchored round was unexpectedly accepted");
        }
        const staleMsg = [staleErr.code, staleErr.message, staleErr.data]
            .filter((v) => v !== undefined && v !== null)
            .join(" ");
        if (!staleMsg.includes("1010") || !/Custom error:\s*1\b/.test(staleMsg)) {
            throw new Error(
                `expected InvalidTransaction::Custom(1) for stale pre-stall prevote, got: ${staleMsg}`,
            );
        }
        console.log("📜", `stale pre-stall prevote rejected as expected: ${staleMsg}`);

        // Wait for a second consecutive stalled session to verify session_index prevents txpool
        // hash collision ("Already imported") and previous stall evidence stays retained.
        const secondStalledSession = stalledSession + 1;
        await waitBlockAt(aliceApi, secondStalledSession * sessionPeriod + 1);
        const s2Alice = await waitForPrevote(aliceApi, secondStalledSession, alice.address);
        if (s2Alice.isNone) {
            throw new Error(`missing Alice StallPrevote in second stalled session ${secondStalledSession}`);
        }
        const s2AliceRec = s2Alice.unwrap();
        if (!verifiedCooldown) {
            verifiedCooldown = await verifyCooldownUpgrade(secondStalledSession, s2AliceRec);
        }
        const s2Bob = await waitForPrevote(aliceApi, secondStalledSession, bob.address);
        const s2Charlie = await aliceApi.query.validator.stallPrevotes(secondStalledSession, charlie.address);
        console.log(
            "📜",
            `StallPrevotes(session=${secondStalledSession}): alice=${JSON.stringify(s2Alice.toJSON())} bob=${JSON.stringify(s2Bob.toJSON())} charlie=${JSON.stringify(s2Charlie.toJSON())}`,
        );
        if (s2Bob.isNone) {
            throw new Error(`missing Bob StallPrevote in second stalled session ${secondStalledSession}`);
        }
        for (const [label, rec] of [["Alice", s2AliceRec], ["Bob", s2Bob.unwrap()]]) {
            const set = rec.setId.toNumber();
            const rnd = rec.round.toNumber();
            if (set < anchored.setId || (set === anchored.setId && rnd <= anchored.round)) {
                throw new Error(`${label} session ${secondStalledSession} StallPrevote (${set}, ${rnd}) did not exceed anchored (${anchored.setId}, ${anchored.round})`);
            }
            if (!rec.isCanonical.isTrue) {
                throw new Error(`expected canonical StallPrevote for ${label} in session ${secondStalledSession}`);
            }
        }
        if (s2Charlie.isSome) {
            throw new Error(`paused Charlie unexpectedly recorded a StallPrevote in session ${secondStalledSession}`);
        }
        if (!verifiedCooldown) {
            throw new Error("insufficient cooldown window in both stalled sessions");
        }
        const prevAlice = await aliceApi.query.validator.stallPrevotes(stalledSession, alice.address);
        const prevBob = await aliceApi.query.validator.stallPrevotes(stalledSession, bob.address);
        if (prevAlice.isNone || prevBob.isNone) {
            throw new Error(`previous stalled session ${stalledSession} StallPrevotes were unexpectedly missing`);
        }

        console.log("📜", "stall checks passed (2 consecutive stalled sessions, stale rejected, cooldown auto-landed)");
        return 1;
    } catch (e) {
        console.error("📜", `FAIL: ${e.message}`);
        return 0;
    } finally {
        await aliceApi?.disconnect().catch(() => {});
        await minerApi?.disconnect().catch(() => {});
    }
}

module.exports = { run };
