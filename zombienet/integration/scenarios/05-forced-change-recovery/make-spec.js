// Prints a raw chain spec derived from the integration preset with Alice and
// Bob as equal zero-bond genesis validators and Root Scheduler::Agenda entries
// for grandpa.noteStalled(2, 5) at blocks 45 and 75.
const fs = require("fs");
const { once } = require("events");
const net = require("net");
const os = require("os");
const path = require("path");
const { execFileSync, spawn } = require("child_process");
const { ApiPromise, WsProvider } = require("@polkadot/api");
const { Keyring } = require("@polkadot/keyring");
const { cryptoWaitReady } = require("@polkadot/util-crypto");

const HARNESS = path.resolve(__dirname, "../..");
const BIN = path.resolve(HARNESS, "../../target/release/numen");
const FIRST_STALL_BLOCK = 45;
const SECOND_STALL_BLOCK = 75;
const FORCED_DELAY = 2;
const FORCED_MEDIAN = 5;
const MAX_SPEC_BUFFER = 64 * 1024 * 1024;

function freePort() {
    return new Promise((resolve, reject) => {
        const srv = net.createServer();
        srv.unref();
        srv.on("error", reject);
        srv.listen(0, "127.0.0.1", () => {
            const { port } = srv.address();
            srv.close(() => resolve(port));
        });
    });
}

function buildTwoValidatorRawSpec(tmpDir, bobAccount, bobGrandpa) {
    const plainBuf = execFileSync(BIN, ["export-chain-spec", "--chain", "integration"], {
        maxBuffer: MAX_SPEC_BUFFER,
    });
    const safeText = plainBuf
        .toString("utf8")
        .replace(/([:,\[][\s\n]*)(\d{16,})(?=[\s\n]*[,\]\}])/g, '$1"__U128__$2"');
    const plain = JSON.parse(safeText);
    const patch = plain.genesis.runtimeGenesis.patch;
    if (!patch.session.keys.some(([who]) => who === bobAccount)) {
        patch.session.keys.push([bobAccount, bobAccount, { grandpa: bobGrandpa }]);
    }
    if (!patch.validator.initialValidators.includes(bobAccount)) {
        patch.validator.initialValidators.push(bobAccount);
    }
    const plainPath = path.join(tmpDir, "plain.json");
    const rawPath = path.join(tmpDir, "raw.json");
    fs.writeFileSync(
        plainPath,
        JSON.stringify(plain).replace(/"__U128__(\d+)"/g, "$1"),
    );
    const rawBuf = execFileSync(BIN, ["export-chain-spec", "--chain", plainPath, "--raw"], {
        maxBuffer: MAX_SPEC_BUFFER,
    });
    fs.writeFileSync(rawPath, rawBuf);
    return { rawPath, spec: JSON.parse(rawBuf.toString("utf8")) };
}

async function main() {
    await cryptoWaitReady();
    const sr = new Keyring({ type: "sr25519", ss58Format: 42 });
    const ed = new Keyring({ type: "ed25519", ss58Format: 42 });
    const bobAccount = sr.addFromUri("//Bob").address;
    const bobGrandpa = ed.addFromUri("//Bob").address;

    const rpcPort = await freePort();
    const p2pPort = await freePort();
    let proc = null;
    let api = null;
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "numen-f01-spec-"));
    try {
        const { rawPath, spec } = buildTwoValidatorRawSpec(tmpDir, bobAccount, bobGrandpa);
        proc = spawn(BIN, [
            "--chain", rawPath,
            "--base-path", tmpDir,
            "--rpc-port", String(rpcPort),
            "--listen-addr", `/ip4/127.0.0.1/tcp/${p2pPort}`,
            "--no-mdns",
            "--reserved-only",
            "--no-telemetry",
            "--no-prometheus",
            "--unsafe-force-node-key-generation",
        ], { stdio: "ignore" });
        await once(proc, "spawn");

        for (let i = 0; i < 60; i += 1) {
            await new Promise((r) => setTimeout(r, 500));
            const provider = new WsProvider(`ws://127.0.0.1:${rpcPort}`, false);
            try {
                await provider.connect();
                api = await ApiPromise.create({ provider, throwOnConnect: true, noInitWarn: true });
                await api.isReady;
                break;
            } catch (_) {
                await provider.disconnect().catch(() => {});
                api = null;
            }
        }
        if (!api) {
            throw new Error("probe node did not expose RPC within timeout");
        }
        const callHex = api.tx.grandpa.noteStalled(FORCED_DELAY, FORCED_MEDIAN).method.toHex();
        const agendaMeta = api.query.scheduler.agenda.creator.meta;
        const agendaType = api.registry.lookup.getTypeDef(agendaMeta.type.asMap.value).type;
        const agendaVal = api.registry.createType(agendaType, [
            {
                maybeId: null,
                priority: 0,
                call: { Inline: callHex },
                maybePeriodic: null,
                origin: { system: "Root" },
            },
        ]).toHex();

        for (const targetBlock of [FIRST_STALL_BLOCK, SECOND_STALL_BLOCK]) {
            const agendaKey = api.query.scheduler.agenda.key(targetBlock);
            spec.genesis.raw.top[agendaKey] = agendaVal;
        }
        spec.id = "integration_forced_change";
        spec.name = "Integration Forced Change";
        spec.bootNodes = [];
        process.stdout.write(JSON.stringify(spec));
    } finally {
        if (api) await api.disconnect().catch(() => {});
        if (proc?.pid && proc.exitCode === null && proc.signalCode === null) {
            await new Promise((resolve) => {
                proc.once("exit", resolve);
                try {
                    proc.kill("SIGTERM");
                } catch (_) {
                    resolve();
                    return;
                }
                setTimeout(() => {
                    try {
                        proc.kill("SIGKILL");
                    } catch (_) {}
                    resolve();
                }, 5000).unref();
            });
        }
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
}

main().catch((err) => {
    console.error(err);
    process.exit(1);
});
