// "<m1,m2,...>,<h>"

const {
    addressHex,
    connect,
    getUri,
    powAuthorHexFromHeader,
    waitBlockAt,
    waitFinalizedAt,
} = require("../../js-scripts/lib");
const { Keyring } = require("@polkadot/keyring");
const { cryptoWaitReady } = require("@polkadot/util-crypto");

async function connectAll(networkInfo, nodeNames) {
    const apis = {};
    for (const name of nodeNames) apis[name] = await connect(networkInfo, name);
    return apis;
}

async function waitAllFinalized(apis, height) {
    for (const [name, api] of Object.entries(apis)) {
        await waitFinalizedAt(api, height);
        console.log("📜", `  ${name.padEnd(8)} finalized >= #${height}`);
    }
}

async function assertFinalizedConsistency(apis, height) {
    const nodeNames = Object.keys(apis);
    for (let h = 1; h <= height; h += 1) {
        let reference = null;
        let referenceFrom = null;
        for (const name of nodeNames) {
            const hash = (await apis[name].rpc.chain.getBlockHash(h)).toHex();
            if (reference === null) {
                reference = hash;
                referenceFrom = name;
            } else if (hash !== reference) {
                throw new Error(`height #${h} ${name}=${hash} != ${referenceFrom}=${reference}`);
            }
        }
        console.log("📜", `  #${h} hash = ${reference}`);
    }
}

function buildWatch(names, keyring) {
    const watch = {};
    for (const name of names) {
        const kp = keyring.addFromUri(getUri(name));
        watch[name] = {
            address: kp.address,
            addressHex: addressHex(kp.address),
            blocks: 0,
        };
    }
    const byHex = Object.fromEntries(
        Object.entries(watch).map(([n, v]) => [v.addressHex, n])
    );
    return { watch, byHex };
}

async function snapshotBalances(alice, watch, rewardPot, treasuryAccount, height) {
    const hash0 = await alice.rpc.chain.getBlockHash(0);
    const hashN = await alice.rpc.chain.getBlockHash(height);
    const apiAt0 = await alice.at(hash0);
    const apiAtN = await alice.at(hashN);
    for (const [name, v] of Object.entries(watch)) {
        v.init = (await apiAt0.query.system.account(v.address)).data.free.toBigInt();
        v.final = (await apiAtN.query.system.account(v.address)).data.free.toBigInt();
        console.log("📜", `  ${name.padEnd(8)} init@#0=${v.init} final@#${height}=${v.final}`);
    }
    const potInit = (await apiAt0.query.system.account(rewardPot)).data.free.toBigInt();
    const potFinal = (await apiAtN.query.system.account(rewardPot)).data.free.toBigInt();
    const treasuryInit = (await apiAt0.query.system.account(treasuryAccount)).data.free.toBigInt();
    const treasuryFinal = (await apiAtN.query.system.account(treasuryAccount)).data.free.toBigInt();
    console.log("📜", `  pot      init@#0=${potInit} final@#${height}=${potFinal}`);
    console.log("📜", `  treasury init@#0=${treasuryInit} final@#${height}=${treasuryFinal}`);
    return {
        potInit,
        potFinal,
        treasuryInit,
        treasuryFinal,
        flushedToTreasury: 0n,
        unallocatedEventTotal: 0n,
        unallocatedEvents: 0,
    };
}

async function countAuthoredBlocks(alice, watch, byHex, rewardPotHex, treasuryHex, potStats, height) {
    let watched = 0;
    let unwatched = 0;
    for (let h = 1; h <= height; h += 1) {
        const hash = await alice.rpc.chain.getBlockHash(h);
        const header = await alice.rpc.chain.getHeader(hash);
        const apiAt = await alice.at(hash);
        const events = await apiAt.query.system.events();
        for (const { event } of events) {
            if (event.section === "balances" && event.method === "Transfer") {
                const [from, to, amount] = event.data;
                if (addressHex(from.toString()) === rewardPotHex) {
                    const toHex = addressHex(to.toString());
                    if (toHex !== treasuryHex) {
                        throw new Error(`unexpected RewardPot transfer to non-treasury recipient ${to.toString()} at #${h}`);
                    }
                    potStats.flushedToTreasury += amount.toBigInt();
                }
            } else if (event.section === "validator" && event.method === "UnallocatedRewardsToTreasury") {
                potStats.unallocatedEvents += 1;
                potStats.unallocatedEventTotal += event.data[1].toBigInt();
            } else if (event.section === "validator" && event.method === "SessionRewardsDistributed") {
                throw new Error(`unexpected SessionRewardsDistributed at #${h} while genesis validator holds zero escrowed bond`);
            }
        }
        const authorHex = powAuthorHexFromHeader(header);
        const who = authorHex ? byHex[authorHex] : null;
        if (who) {
            watch[who].blocks += 1;
            watched += 1;
            console.log("📜", `  #${h} -> ${who}`);
        } else {
            unwatched += 1;
            console.log("📜", `  #${h} -> (unwatched ${authorHex || "no-digest"})`);
        }
    }

    console.log("📜", `  authored #1..#${height} watched=${watched}, unwatched=${unwatched}`);
}

function assertRewards(watch, minerReward, potStats, potReward, height) {
    for (const [name, v] of Object.entries(watch)) {
        const delta = v.final - v.init;
        const expected = BigInt(v.blocks) * minerReward;
        const tag = delta === expected ? "ok" : "MISMATCH";
        console.log("📜", `  ${name.padEnd(8)} blocks=${v.blocks} delta=${delta} expected=${expected}  [${tag}]`);
        if (delta !== expected) throw new Error(`miner reward reconciliation failed for ${name}`);
    }
    if (potStats.unallocatedEvents < 1 || potStats.flushedToTreasury <= 0n) {
        throw new Error(
            `expected UnallocatedRewardsToTreasury flush from zero-bond genesis session (events=${potStats.unallocatedEvents}, flushed=${potStats.flushedToTreasury})`,
        );
    }
    if (potStats.unallocatedEventTotal !== potStats.flushedToTreasury) {
        throw new Error(
            `UnallocatedRewardsToTreasury total ${potStats.unallocatedEventTotal} diverged from RewardPot transfers ${potStats.flushedToTreasury}`,
        );
    }
    const potDelta = potStats.potFinal - potStats.potInit;
    const potExpected = BigInt(height) * potReward - potStats.flushedToTreasury;
    const potTag = potDelta === potExpected ? "ok" : "MISMATCH";
    console.log("📜", `  pot      flushedToTreasury=${potStats.flushedToTreasury} delta=${potDelta} expected=${potExpected}  [${potTag}]`);
    if (potDelta !== potExpected) throw new Error(`validator pot reconciliation failed`);

    const treasuryDelta = potStats.treasuryFinal - potStats.treasuryInit;
    const treasuryTag = treasuryDelta === potStats.flushedToTreasury ? "ok" : "MISMATCH";
    console.log("📜", `  treasury delta=${treasuryDelta} expected=${potStats.flushedToTreasury}  [${treasuryTag}]`);
    if (treasuryDelta !== potStats.flushedToTreasury) throw new Error(`treasury flush reconciliation failed`);
}

async function run(_zombie, networkInfo, args) {
    if (!args || args.length < 2) {
        console.error("📜", `  usage with "<m1>,<m2>,...,<h>", got args=${JSON.stringify(args)}`);
        return 0;
    }
    const height = Number(args[args.length - 1]);
    const names = args.slice(0, args.length - 1).map((s) => String(s).trim()).filter(Boolean);
    if (!Number.isFinite(height) || height < 1 || names.length === 0) {
        console.error("📜", `  bad args miners=${JSON.stringify(names)} h=${height}`);
        return 0;
    }

    await cryptoWaitReady();
    const keyring = new Keyring({ type: "sr25519" });

    const nodeNames = Object.keys(networkInfo.nodesByName);
    console.log("📜", `  nodes = ${nodeNames.join(",")}`);
    console.log("📜", `  watched miners = ${names.join(",")}, target height = #${height}`);

    const apis = await connectAll(networkInfo, nodeNames);
    try {
        const alice = apis.alice || apis[nodeNames[0]];

        await waitBlockAt(alice, height);
        await waitAllFinalized(apis, height);
        await assertFinalizedConsistency(apis, height);

        // Gross reward halves every HalvingInterval blocks. Integration runs
        // stay far below the first boundary and split each block half to the
        // miner and half to the validator pot, while genesis validators carry
        // zero escrowed bond so session end flushes the pot to Treasury.
        const grossReward = alice.consts.blockReward.initialReward.toBigInt();
        const minerReward = grossReward / 2n;
        const potReward = grossReward - minerReward;
        const rewardPot = alice.consts.validator.rewardPot.toString();
        const rewardPotHex = addressHex(rewardPot);
        const treasuryAccount = alice.consts.validator.treasuryAccount.toString();
        const treasuryHex = addressHex(treasuryAccount);
        console.log("📜", `  gross/block=${grossReward} miner/block=${minerReward} pot/block=${potReward}`);

        const { watch, byHex } = buildWatch(names, keyring);
        const potStats = await snapshotBalances(alice, watch, rewardPot, treasuryAccount, height);
        await countAuthoredBlocks(alice, watch, byHex, rewardPotHex, treasuryHex, potStats, height);
        assertRewards(watch, minerReward, potStats, potReward, height);

        return 1;
    } catch (e) {
        console.error("📜", `  ${e.message}`);
        return 0;
    } finally {
        for (const a of Object.values(apis)) await a.disconnect();
    }
}

module.exports = { run };
