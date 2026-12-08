// Run with: node --test tests/js/
// Uses real output captured from AlmaLinux/CentOS lab clusters (tests/fixtures/samples).
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");

const pcs = require("../src/pcs-status.js");
const coro = require("../src/corosync-check.js");

const SAMPLES = path.join(__dirname, "fixtures", "samples");
const sample = (name) => fs.readFileSync(path.join(SAMPLES, name), "utf8");
const run = (name) => pcs.analyze(pcs.parse(sample(name)));
const titles = (findings) => findings.map((f) => f.severity + ": " + f.title);
const has = (findings, severity, re) => findings.some((f) => f.severity === severity && re.test(f.title));

// ------------------------------------------------------------ pcs status

test("healthy OS9 cluster has no problems", () => {
  const p = pcs.parse(sample("os9-healthy.txt"));
  assert.equal(p.clusterName, "labcl");
  assert.equal(p.quorum, "with");
  assert.deepEqual(p.nodes.map((n) => n.name + ":" + n.state), ["ha1:online", "ha2:online"]);
  const f = pcs.analyze(p);
  assert.equal(f[0].severity, "ok", titles(f).join("\n"));
  assert.ok(has(f, "info", /disabled/));
});

test("full format node list is parsed", () => {
  const p = pcs.parse(sample("os9-healthy-full.txt"));
  assert.deepEqual(p.nodes.map((n) => n.state), ["online", "online"]);
  assert.equal(p.resources.filter((r) => r.stonith).length, 2);
});

test("fence devices that failed to start are critical", () => {
  const f = run("os9-fence-start-timeout.txt");
  assert.ok(has(f, "critical", /Fence device fence_ha1 is Stopped/), titles(f).join("\n"));
  assert.ok(has(f, "critical", /Failed action: fence_ha1 start on ha2/), titles(f).join("\n"));
  assert.match(f.find((x) => /Failed action: fence_ha1/.test(x.title)).detail, /timed out/);
});

test("recovered resource failure is a warning with cleanup advice", () => {
  const f = run("os9-resource-failed-full.txt");
  const fa = f.find((x) => /Failed action: app monitor on ha1/.test(x.title));
  assert.ok(fa, titles(f).join("\n"));
  assert.equal(fa.severity, "warning");
  assert.match(fa.title, /Simulated failure/);
  assert.match(fa.detail, /running now/);
  assert.ok(has(f, "warning", /lost connectivity \(pingd=0\)/));
});

test("maintenance mode, standby and unmanaged", () => {
  const p = pcs.parse(sample("os9-standby-maint-unmanaged.txt"));
  assert.equal(p.maintenanceMode, true);
  const f = pcs.analyze(p);
  assert.ok(has(f, "warning", /maintenance mode is on/));
  assert.ok(has(f, "info", /ha2 is in standby/));
  // in maintenance mode, stopped resources are not reported as placement problems
  assert.ok(!has(f, "warning", /Stopped but not disabled/), titles(f).join("\n"));
});

test("failed fencing action", () => {
  const f = run("os9-fencing-failed.txt");
  assert.ok(has(f, "critical", /Fencing failed: reboot of ha2/), titles(f).join("\n"));
});

test("unclean node with pending fencing", () => {
  const f = run("os9-node-unclean-fence-failing.txt");
  assert.ok(has(f, "critical", /ha2 is UNCLEAN/));
  assert.ok(has(f, "critical", /Fencing is pending/));
  assert.ok(has(f, "critical", /fence_ha2 is FAILED/), titles(f).join("\n"));
  assert.equal(f[0].severity, "critical");
});

test("successful fencing history is reported as info", () => {
  const f = run("os9-node-offline-fenced-full.txt");
  assert.ok(has(f, "info", /A node was fenced: reboot of ha2 successful/), titles(f).join("\n"));
});

test("OS10 pacemaker 3 output", () => {
  const p = pcs.parse(sample("os10-resource-failed-full.txt"));
  assert.match(p.dcVersion, /^3\.0/);
  const f = pcs.analyze(p);
  assert.ok(has(f, "warning", /fence_a91 is banned from a92 \(fail-count=INFINITY\)/), titles(f).join("\n"));
  assert.ok(has(f, "critical", /Failed action: fence_a92 start on a92/));
  const s = pcs.analyze(pcs.parse(sample("os10-fence-unreachable.txt")));
  assert.ok(has(s, "critical", /Failed action: fence_a91 start on a92 - Error occurred/), titles(s).join("\n"));
  assert.ok(has(pcs.analyze(pcs.parse(sample("os10-standby.txt"))), "info", /a92 is in standby/));
});

test("OS8 double-colon agent format", () => {
  const p = pcs.parse(sample("os8-failures.txt"));
  assert.equal(p.resources.find((r) => r.id === "vip").agent, "ocf::heartbeat:IPaddr2");
  assert.equal(p.failedActions.length, 3);
  assert.equal(p.failedActions[0].resource, "app");
  assert.equal(p.failedActions[0].op, "monitor");
});

test("OS7 format: no bullets, wrapped failed actions, pcsd inactive", () => {
  const p = pcs.parse(sample("os7-status.txt"));
  assert.deepEqual(p.nodes.map((n) => n.name), ["n71", "n72"]);
  assert.equal(p.resources.length, 4);
  assert.equal(p.failedActions.length, 2);
  assert.equal(p.failedActions[0].resource, "fence_n72");
  assert.equal(p.failedActions[0].op, "start");
  assert.ok(p.failedActions[0].timedOut);
  const f = pcs.analyze(p);
  assert.ok(has(f, "warning", /pcsd is inactive/), titles(f).join("\n"));
});

test("quorum loss and missing DC (synthetic)", () => {
  const text = "Cluster name: x\nCluster Summary:\n  * Current DC: NONE\n" +
    "  * Current DC: n1 (version 2.1.7) - partition WITHOUT quorum\nNode List:\n  * Node n2: OFFLINE\n  * Online: [ n1 ]\n" +
    "Full List of Resources:\n  * vip\t(ocf:heartbeat:IPaddr2):\t Stopped\n";
  const f = pcs.analyze(pcs.parse(text));
  assert.ok(has(f, "critical", /WITHOUT quorum/));
  assert.ok(has(f, "warning", /n2 is OFFLINE/));
  assert.ok(has(f, "warning", /No fence \(stonith\) devices/));
  assert.ok(has(f, "warning", /vip is Stopped but not disabled/));
});

test("garbage input", () => {
  const f = pcs.analyze(pcs.parse("hello world"));
  assert.equal(f.length, 1);
  assert.match(f[0].title, /does not look like/);
});

// ------------------------------------------------------------ corosync.conf

test("OS9 sample: two_node with wait_for_all 0 is critical", () => {
  const r = coro.analyze(sample("os9-corosync.conf"));
  assert.equal(r.summary.generation, "corosync 3 (RHEL 8/9/10)");
  assert.equal(r.summary.links, 2);
  assert.ok(has(r.findings, "critical", /wait_for_all is explicitly off/), titles(r.findings).join("\n"));
  assert.ok(!has(r.findings, "warning", /Only one cluster network link/));
  assert.ok(!has(r.findings, "warning", /not encrypted/));
});

test("OS8 sample: single link warning, two-node fence race info", () => {
  const r = coro.analyze(sample("os8-corosync.conf"));
  assert.ok(has(r.findings, "warning", /Only one cluster network link/));
  assert.ok(has(r.findings, "info", /fencing is your tie-breaker/));
  assert.ok(!r.findings.some((f) => f.severity === "critical"), titles(r.findings).join("\n"));
});

test("OS10 sample: two links, encrypted, no criticals", () => {
  const r = coro.analyze(sample("os10-corosync.conf"));
  assert.equal(r.summary.nodes, 2);
  assert.ok(!r.findings.some((f) => f.severity === "critical" || f.severity === "warning"), titles(r.findings).join("\n"));
});

test("OS7 sample: corosync 2 with secauth off", () => {
  const r = coro.analyze(sample("os7-corosync.conf"));
  assert.equal(r.summary.generation, "corosync 2 (RHEL 7)");
  assert.ok(has(r.findings, "warning", /secauth is off/));
  assert.ok(has(r.findings, "warning", /Only one cluster network link/));
});

test("synthetic misconfigurations", () => {
  const text = `totem {
  version: 2
  transport: knet
  token: 500
  consensus: 400
}
nodelist {
  node { ring0_addr: 10.0.0.1
    name: a
    nodeid: 1 }
}`;
  // the inline-brace form above is not valid corosync syntax; parser must report it
  const r = coro.analyze(text);
  assert.ok(has(r.findings, "critical", /Syntax problem/));

  const r2 = coro.analyze(`totem {
  transport: knet
  token: 500
  consensus: 400
}
nodelist {
  node {
    ring0_addr: 10.0.0.1
    name: a
    nodeid: 1
  }
  node {
    ring0_addr: 10.0.0.1
    name: b
    nodeid: 1
  }
  node {
    ring0_addr: 10.0.0.3
    name: c
    nodeid: 3
  }
}
quorum {
  provider: corosync_votequorum
  two_node: 1
}
logging {
  to_logfile: yes
  debug: on
}`);
  const t = titles(r2.findings).join("\n");
  assert.ok(has(r2.findings, "critical", /Duplicate nodeid 1/), t);
  assert.ok(has(r2.findings, "critical", /Address 10.0.0.1 is used twice/), t);
  assert.ok(has(r2.findings, "critical", /two_node: 1 with 3 nodes/), t);
  assert.ok(has(r2.findings, "critical", /consensus must be larger/), t);
  assert.ok(has(r2.findings, "warning", /token=500ms is very low/), t);
  assert.ok(has(r2.findings, "warning", /not encrypted/), t);
  assert.ok(has(r2.findings, "warning", /cluster_name is not set/), t);
  assert.ok(has(r2.findings, "warning", /Debug logging/), t);
  assert.ok(has(r2.findings, "warning", /no logfile/), t);
});

test("two nodes without two_node or qdevice; qdevice checks", () => {
  const base = (q) => `totem {
  cluster_name: c
  transport: knet
  crypto_cipher: aes256
  crypto_hash: sha256
}
nodelist {
  node {
    ring0_addr: 10.0.0.1
    ring1_addr: 10.1.0.1
    name: a
    nodeid: 1
  }
  node {
    ring0_addr: 10.0.0.2
    ring1_addr: 10.1.0.2
    name: b
    nodeid: 2
  }
}
quorum {
  provider: corosync_votequorum
${q}
}`;
  assert.ok(has(coro.analyze(base("")).findings, "critical", /without two_node or qdevice/));
  const withDev = coro.analyze(base("  two_node: 1\n  device {\n    model: net\n  }"));
  assert.ok(has(withDev.findings, "critical", /two_node and a quorum device/));
  assert.ok(has(withDev.findings, "critical", /no net \{ host \}/));
  const good = coro.analyze(base("  device {\n    model: net\n    net {\n      host: qnetd\n      algorithm: ffsplit\n    }\n  }"));
  assert.equal(good.findings[0].severity, "ok", titles(good.findings).join("\n"));
});

test("not a corosync.conf", () => {
  const r = coro.analyze("hello: world");
  assert.match(r.findings[0].title, /does not look like/);
});
