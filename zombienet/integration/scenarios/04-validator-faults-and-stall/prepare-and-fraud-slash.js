// Onboards weighted validators on a separated miner/validator topology, injects a
// forged state-challenge proof to verify automatic full-node fraud slashing, and
// prepares an unbonding account before the heavy validator is paused.
// Returns 1 on success, 0 on failure.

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
const { Keyring } = require("@polkadot/keyring");
const { blake2AsHex, cryptoWaitReady, decodeAddress } = require("@polkadot/util-crypto");
const { bnToU8a, hexToU8a, stringToU8a, u8aConcat, u8aToHex } = require("@polkadot/util");

async function sendUnsigned(api, tx) {
    return new Promise((resolve, reject) => {
        let settled = false;
        let unsub = null;
        const finish = (fn, value) => {
            if (settled) return;
            settled = true;
            if (typeof unsub === "function") unsub();
            fn(value);
        };
        tx.send(({ status, dispatchError, events }) => {
            if (dispatchError) {
                let msg = dispatchError.toString();
                if (dispatchError.isModule) {
                    const decoded = api.registry.findMetaError(dispatchError.asModule);
                    msg = `${decoded.section}.${decoded.name}: ${decoded.docs.join(" ")}`;
                }
                return finish(reject, new Error(`unsigned extrinsic failed: ${msg}`));
            }
            if (status.isInBlock || status.isFinalized) {
                return finish(resolve, { status, events, blockHash: status.isInBlock ? status.asInBlock : status.asFinalized });
            }
            if (status.isDropped || status.isInvalid || status.isUsurped || status.isRetracted || status.isFinalityTimeout) {
                return finish(reject, new Error(`unsigned extrinsic terminated: ${status.type}`));
            }
        }).then((fn) => {
            unsub = fn;
            if (settled && typeof unsub === "function") unsub();
        }).catch((err) => finish(reject, err));
    });
}

async function qualifyIdentity(api, registrar, account, handle) {
    const empty = "0x";
    const info = {
        display: handle,
        avatar: empty,
        bio: empty,
        web: empty,
        email: empty,
        github: empty,
        matrix: empty,
        x: `${handle}_val`,
        telegram: empty,
        discord: empty,
    };
    await submitExtrinsic(api, account, api.tx.identity.setIdentity(info));
    await submitExtrinsic(api, account, api.tx.identity.requestJudgement(0, 0));

    const reg = await api.query.identity.identityOf(account.address);
    if (reg.isNone) throw new Error(`identity registration missing for ${handle}`);
    const identityHash = blake2AsHex(reg.unwrap().info.toU8a(), 256);
    await submitExtrinsic(
        api,
        registrar,
        api.tx.identity.provideJudgement(0, account.address, "Reasonable", identityHash),
    );
}

function signKeyOwnershipProof(edPair, ownerAddress) {
    const ownerBytes = decodeAddress(ownerAddress);
    return u8aToHex(edPair.sign(u8aConcat(stringToU8a("POP_"), ownerBytes)));
}

function signStateChallenge(edPair, sessionIndex, slot, challengeBlock, blockHashHex, digestHex) {
    const payload = u8aConcat(
        stringToU8a("NUMN_CHAL_V1"),
        bnToU8a(sessionIndex, { bitLength: 32, isLe: true }),
        new Uint8Array([slot]),
        bnToU8a(challengeBlock, { bitLength: 32, isLe: true }),
        hexToU8a(blockHashHex),
        hexToU8a(digestHex),
    );
    return u8aToHex(edPair.sign(payload));
}

async function findFutureChallenge(api, accountHex, fromBlock, endBlock) {
    for (let h = fromBlock; h <= endBlock; h += 1) {
        const raw = await api.rpc.state.call(
            "ValidatorQualityApi_challenges_at_block",
            u8aToHex(bnToU8a(h, { bitLength: 32, isLe: true })),
        );
        const list = api.registry.createType("Vec<(u32, u8, AccountId32, [u8; 32])>", raw);
        for (const [sessionIndex, slot, account] of list) {
            if (addressHex(account.toString()) === accountHex) {
                return {
                    sessionIndex: sessionIndex.toNumber(),
                    slot: slot.toNumber(),
                    block: h,
                };
            }
        }
    }
    return null;
}

async function run(_zombie, networkInfo, _args) {
    let aliceApi = null;
    let bobApi = null;
    let charlieApi = null;

    try {
        aliceApi = await connect(networkInfo, "alice");
        bobApi = await connect(networkInfo, "bob");
        charlieApi = await connect(networkInfo, "charlie");
        await cryptoWaitReady();
        const edKeyring = new Keyring({ type: "ed25519" });
        const daveFraudGran = edKeyring.addFromUri("//Dave//fraud");
        const eveUnbondGran = edKeyring.addFromUri("//Eve//unbond");

        const alice = await pair("//Alice");
        const bob = await pair("//Bob");
        const charlie = await pair("//Charlie");
        const dave = await pair("//Dave");
        const eve = await pair("//Eve");

        const minBond = aliceApi.consts.validator.minBond.toBigInt();
        const sessionPeriod = aliceApi.consts.validator.sessionPeriod.toNumber();
        const bobBond = minBond * 10n;
        const charlieBond = minBond * 30n;
        const daveBond = minBond * 5n;
        const eveBond = minBond * 2n;

        await waitBlockAt(aliceApi, 2);

        // 1. Onboard Bob (10x) and Charlie (30x) using their live node keystores.
        for (const [acct, nodeApi, bond, label] of [
            [bob, bobApi, bobBond, "bob"],
            [charlie, charlieApi, charlieBond, "charlie"],
        ]) {
            await qualifyIdentity(aliceApi, alice, acct, label);
            const ownerBytes = u8aToHex(decodeAddress(acct.address));
            const generated = (await nodeApi.rpc.author.rotateKeysWithOwner(ownerBytes)).toJSON();
            await submitExtrinsic(
                aliceApi,
                acct,
                aliceApi.tx.session.setKeys(generated.keys, generated.proof),
            );
            await submitExtrinsic(aliceApi, acct, aliceApi.tx.validator.lock(bond));
        }

        // 2. Onboard Dave (5x) with an offline key held only in this script so no running
        //    node races our forged state-challenge submission.
        await qualifyIdentity(aliceApi, alice, dave, "dave");
        await submitExtrinsic(
            aliceApi,
            dave,
            aliceApi.tx.session.setKeys(
                { grandpa: u8aToHex(daveFraudGran.publicKey) },
                signKeyOwnershipProof(daveFraudGran, dave.address),
            ),
        );
        await submitExtrinsic(aliceApi, dave, aliceApi.tx.validator.lock(daveBond));
        console.log("📜", "onboarded Bob(10x), Charlie(30x), Dave(5x) in session 0");

        // 3. Wait until Session 2 when Bob, Charlie, and Dave are sitting.
        let sittingSession = null;
        for (let step = 0; step < 3; step += 1) {
            const cur = await waitForSessionRotations(aliceApi, 1);
            if (
                await sessionContainsValidator(aliceApi, bob.address) &&
                await sessionContainsValidator(aliceApi, charlie.address) &&
                await sessionContainsValidator(aliceApi, dave.address)
            ) {
                sittingSession = cur;
                break;
            }
        }
        if (sittingSession === null) {
            throw new Error("Bob, Charlie, and Dave never entered session.validators()");
        }

        const snap = (await aliceApi.query.validator.currentSessionSnapshot()).unwrap();
        const startBlock = snap.startBlock.toNumber();
        const curHead = (await aliceApi.rpc.chain.getHeader()).number.toNumber();
        const daveHex = addressHex(dave.address);
        const challenge = await findFutureChallenge(
            aliceApi,
            daveHex,
            curHead + 1,
            startBlock + sessionPeriod - 1,
        );
        if (!challenge) {
            throw new Error(`no upcoming challenge slot found for Dave in session ${sittingSession}`);
        }
        console.log(
            "📜",
            `waiting for Dave challenge block #${challenge.block} (session=${challenge.sessionIndex} slot=${challenge.slot})`,
        );

        // 4. Wait for Dave's challenge block and submit a forged digest.
        await waitBlockAt(aliceApi, challenge.block);
        const challengeHash = (await aliceApi.rpc.chain.getBlockHash(challenge.block)).toHex();
        const bogusDigest = `0x${"de".repeat(32)}`;
        const signature = signStateChallenge(
            daveFraudGran,
            challenge.sessionIndex,
            challenge.slot,
            challenge.block,
            challengeHash,
            bogusDigest,
        );

        const escrowBefore = (await aliceApi.query.validator.totalBondedEscrow()).toBigInt();
        const injected = await sendUnsigned(
            aliceApi,
            aliceApi.tx.validator.submitStateProof(
                {
                    sessionIndex: challenge.sessionIndex,
                    slot: challenge.slot,
                    challengeBlock: challenge.block,
                    blockHash: challengeHash,
                    digest: bogusDigest,
                },
                signature,
                u8aToHex(daveFraudGran.publicKey),
            ),
        );
        const injectedAt = (await aliceApi.rpc.chain.getHeader(injected.blockHash)).number.toNumber();
        console.log("📜", `injected forged StateProof for Dave at block #${injectedAt}`);

        // 5. Verify honest full nodes automatically detect the mismatch and slash Dave 100% to Treasury.
        let slashedAt = null;
        let sawFraudEvent = false;
        let sawSlashEvent = false;
        let sawKickEvent = false;
        let treasuryTransfer = 0n;
        const escrowHex = addressHex(aliceApi.consts.validator.bondEscrow.toString());
        const treasuryHex = addressHex(aliceApi.consts.validator.treasuryAccount.toString());

        for (let h = injectedAt; h <= injectedAt + 12; h += 1) {
            await waitBlockAt(aliceApi, h);
            const hash = await aliceApi.rpc.chain.getBlockHash(h);
            const apiAt = await aliceApi.at(hash);
            const records = await apiAt.query.system.events();
            for (const { event } of records) {
                if (event.section === "validator" && event.method === "StateProofFraudSlashed") {
                    if (addressHex(event.data[0].toString()) === daveHex) sawFraudEvent = true;
                } else if (event.section === "validator" && event.method === "ValidatorSlashed") {
                    if (
                        addressHex(event.data[0].toString()) === daveHex &&
                        event.data[1].toBigInt() === daveBond &&
                        event.data[2].toString() === "StateFraud"
                    ) {
                        sawSlashEvent = true;
                    }
                } else if (event.section === "validator" && event.method === "ValidatorKicked") {
                    if (
                        addressHex(event.data[0].toString()) === daveHex &&
                        event.data[1].toString() === "StateFraud"
                    ) {
                        sawKickEvent = true;
                    }
                } else if (event.section === "balances" && event.method === "Transfer") {
                    if (
                        addressHex(event.data[0].toString()) === escrowHex &&
                        addressHex(event.data[1].toString()) === treasuryHex
                    ) {
                        treasuryTransfer += event.data[2].toBigInt();
                    }
                }
            }
            if (sawFraudEvent && sawSlashEvent && sawKickEvent) {
                slashedAt = h;
                break;
            }
        }
        if (slashedAt === null) {
            throw new Error(
                `auto fraud slash did not land within 12 blocks (fraud=${sawFraudEvent}, slash=${sawSlashEvent}, kick=${sawKickEvent})`,
            );
        }
        if (treasuryTransfer !== daveBond) {
            throw new Error(`expected escrow slash transfer ${daveBond}, got ${treasuryTransfer}`);
        }
        const escrowAfter = (await aliceApi.query.validator.totalBondedEscrow()).toBigInt();
        if (escrowBefore - escrowAfter !== daveBond) {
            throw new Error(
                `expected TotalBondedEscrow to drop by ${daveBond}, got ${escrowBefore} -> ${escrowAfter}`,
            );
        }
        const slashHash = await aliceApi.rpc.chain.getBlockHash(slashedAt);
        const slashApi = await aliceApi.at(slashHash);
        const daveBondAfter = await slashApi.query.validator.validatorBonds(dave.address);
        if (
            daveBondAfter.isNone ||
            !daveBondAfter.unwrap().status.isKicked ||
            daveBondAfter.unwrap().amount.toBigInt() !== 0n
        ) {
            throw new Error(
                `expected slashed sitting Dave to be Kicked with 0 bond at #${slashedAt}, got ${JSON.stringify(daveBondAfter.toJSON())}`,
            );
        }
        const cooldownPeriod = aliceApi.consts.validator.rejoinCooldownPeriod.toNumber();
        const daveCooldown = await slashApi.query.validator.rejoinCooldown(dave.address);
        if (daveCooldown.isNone || daveCooldown.unwrap().toNumber() !== slashedAt + cooldownPeriod) {
            throw new Error(
                `expected RejoinCooldown=${slashedAt + cooldownPeriod} for Dave, got ${JSON.stringify(daveCooldown.toJSON())}`,
            );
        }
        console.log("📜", `auto fraud challenger slashed Dave (${daveBond}) at block #${slashedAt}`);

        // 6. Wait for Session 3 rotation so kicked Dave leaves DesiredValidators, freeing
        //    a slot for Eve to lock and immediately requestExit() (unbonding freezes during stall).
        const maxValidators = aliceApi.consts.validator.maxValidators.toNumber();
        let s3 = await waitForSessionRotations(aliceApi, 1);
        if ((await aliceApi.query.validator.desiredValidators()).length >= maxValidators) {
            s3 = await waitForSessionRotations(aliceApi, 1);
        }
        await qualifyIdentity(aliceApi, alice, eve, "eve");
        await submitExtrinsic(
            aliceApi,
            eve,
            aliceApi.tx.session.setKeys(
                { grandpa: u8aToHex(eveUnbondGran.publicKey) },
                signKeyOwnershipProof(eveUnbondGran, eve.address),
            ),
        );
        await submitExtrinsic(
            aliceApi,
            eve,
            aliceApi.tx.utility.batchAll([
                aliceApi.tx.validator.lock(eveBond),
                aliceApi.tx.validator.requestExit(),
            ]),
        );
        const eveExitBlock = (await aliceApi.rpc.chain.getHeader()).number.toNumber();
        const eveBondInfo = await aliceApi.query.validator.validatorBonds(eve.address);
        if (eveBondInfo.isNone || eveBondInfo.unwrap().unlockBlock.isNone) {
            throw new Error("expected Eve pending exit to schedule unbonding immediately");
        }
        const eveUnlock = eveBondInfo.unwrap().unlockBlock.unwrap().toNumber();
        await waitFinalizedAt(aliceApi, eveExitBlock);
        console.log(
            "📜",
            `session ${s3}: Eve scheduled unbonding at #${eveExitBlock} (unlock=#${eveUnlock}); ready to pause Charlie`,
        );

        return 1;
    } catch (e) {
        console.error("📜", `FAIL: ${e.message}`);
        return 0;
    } finally {
        await aliceApi?.disconnect().catch(() => {});
        await bobApi?.disconnect().catch(() => {});
        await charlieApi?.disconnect().catch(() => {});
    }
}

module.exports = { run };
