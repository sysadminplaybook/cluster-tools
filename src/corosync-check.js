/*
 * corosync.conf checker - runs entirely in the browser, nothing is uploaded.
 * Parses corosync 2.x (RHEL 7) and 3.x (RHEL 8/9/10) configuration and
 * flags risky or inconsistent settings.
 * Exposed as SP.corosyncCheck in the browser and as a CommonJS module for tests.
 */
(function (root) {
  "use strict";

  // Parse into { name, values: {key: value}, children: [section...] }
  function parse(text) {
    var top = { name: "", values: {}, children: [] };
    var stack = [top];
    var errors = [];
    var lines = String(text || "").replace(/\r\n?/g, "\n").split("\n");
    for (var i = 0; i < lines.length; i++) {
      var line = lines[i].replace(/#.*$/, "").trim();
      if (!line) continue;
      var m;
      if ((m = /^([A-Za-z0-9_.-]+)\s*\{$/.exec(line))) {
        var sec = { name: m[1].toLowerCase(), values: {}, children: [], line: i + 1 };
        stack[stack.length - 1].children.push(sec);
        stack.push(sec);
      } else if (line === "}") {
        if (stack.length > 1) stack.pop();
        else errors.push("Line " + (i + 1) + ": unexpected closing brace");
      } else if ((m = /^([A-Za-z0-9_.-]+)\s*:\s*(.*)$/.exec(line))) {
        stack[stack.length - 1].values[m[1].toLowerCase()] = m[2].trim();
      } else {
        errors.push("Line " + (i + 1) + ": cannot parse '" + line + "'");
      }
    }
    if (stack.length > 1) errors.push("Missing closing brace for section '" + stack[stack.length - 1].name + "'");
    return { root: top, errors: errors };
  }

  function section(parent, name) {
    for (var i = 0; i < parent.children.length; i++) if (parent.children[i].name === name) return parent.children[i];
    return null;
  }

  function sections(parent, name) {
    return parent.children.filter(function (c) { return c.name === name; });
  }

  function finding(severity, topic, title, detail, fix) {
    return { severity: severity, topic: topic, title: title, detail: detail, fix: fix || [] };
  }

  function yes(v) { return v === "1" || /^(yes|on|true)$/i.test(String(v || "")); }

  function analyze(parsed) {
    var out = [];
    var rootSec = parsed.root;
    parsed.errors.forEach(function (e) {
      out.push(finding("critical", "corosync-syntax", "Syntax problem", e, ["corosync -t   # validates the file on the node (corosync 3)"]));
    });

    var totem = section(rootSec, "totem");
    var nodelist = section(rootSec, "nodelist");
    var quorum = section(rootSec, "quorum");
    var logging = section(rootSec, "logging");
    if (!totem && !nodelist && !quorum) {
      out.push(finding("info", null, "This does not look like corosync.conf",
        "Paste the contents of /etc/corosync/corosync.conf (it is identical on every node).", []));
      return { findings: out, summary: null };
    }

    var tv = totem ? totem.values : {};
    var transport = (tv.transport || "").toLowerCase();
    var generation = transport === "knet" || tv.crypto_cipher || tv.cluster_uuid ? "corosync 3 (RHEL 8/9/10)"
      : (transport === "udpu" || transport === "udp" || tv.secauth) ? "corosync 2 (RHEL 7)" : "unknown";
    var isV3 = /corosync 3/.test(generation);
    var nodes = nodelist ? sections(nodelist, "node") : [];
    var nodeCount = nodes.length;

    // ---- totem
    if (!totem) {
      out.push(finding("critical", "corosync-syntax", "No totem section", "corosync.conf must contain a totem { } section.", []));
    } else {
      if (!tv.cluster_name) out.push(finding("warning", null, "totem.cluster_name is not set", "pcs and pacemaker use the cluster name; set it to the name used when the cluster was created.", []));
      if (isV3 || transport === "knet" || !transport) {
        var cipher = (tv.crypto_cipher || "none").toLowerCase();
        var hash = (tv.crypto_hash || "none").toLowerCase();
        if (cipher === "none" || hash === "none") {
          out.push(finding("warning", "corosync-crypto", "Cluster traffic is not encrypted/authenticated",
            "crypto_cipher=" + cipher + ", crypto_hash=" + hash + ". Anyone on the cluster network could inject corosync messages. pcs enables aes256/sha256 by default on new clusters.",
            ["pcs cluster config update transport crypto cipher=aes256 hash=sha256   # RHEL 8.4+ / 9; needs the cluster stopped"]));
        }
      } else if (transport === "udpu" || transport === "udp") {
        if (!yes(tv.secauth)) {
          out.push(finding("warning", "corosync-crypto", "secauth is off: cluster traffic is not authenticated",
            "On RHEL 7 corosync 2, secauth: on enables authentication and encryption with /etc/corosync/authkey.",
            ["corosync-keygen   # then copy authkey to all nodes, set secauth: on, restart the cluster"]));
        }
        if (transport === "udp") {
          out.push(finding("info", null, "Multicast transport (udp)",
            "Multicast often breaks silently when switches use IGMP snooping without a querier. udpu (unicast) is the safer choice on RHEL 7.", []));
        }
      }
      if (tv.token) {
        var token = parseInt(tv.token, 10);
        if (token < 1000) {
          out.push(finding("warning", "corosync-token", "token=" + token + "ms is very low",
            "A short token timeout makes the cluster declare nodes dead during brief network hiccups or VM pauses (vMotion, snapshots), causing unnecessary fencing.",
            ["# typical: 3000-10000 ms on physical hosts, 10000+ ms on VMs that can be live-migrated"]));
        } else if (token > 60000) {
          out.push(finding("info", "corosync-token", "token=" + token + "ms is very high",
            "Failure detection takes at least this long before fencing even starts, so failover will be slow.", []));
        }
        if (tv.consensus && parseInt(tv.consensus, 10) <= token) {
          out.push(finding("critical", "corosync-token", "consensus must be larger than token",
            "consensus=" + tv.consensus + " <= token=" + token + ". corosync requires consensus > token (default 1.2 x token). Remove consensus to use the default.", []));
        }
      }
    }

    // ---- nodelist
    var hasQdevice = quorum && section(quorum, "device");
    var linkCounts = [];
    if (!nodelist || !nodeCount) {
      out.push(finding("critical", null, "No nodes in nodelist", "corosync 2/3 with udpu or knet needs a nodelist with one node { } block per node.", []));
    } else {
      var ids = {}, addrs = {}, names = {};
      nodes.forEach(function (n, idx) {
        var v = n.values;
        var label = v.name || v.ring0_addr || ("node #" + (idx + 1));
        if (!v.nodeid) out.push(finding(isV3 ? "critical" : "warning", null, "Node " + label + " has no nodeid", "Every node needs a unique nodeid (required with knet).", []));
        else if (ids[v.nodeid]) out.push(finding("critical", null, "Duplicate nodeid " + v.nodeid, "Nodes " + ids[v.nodeid] + " and " + label + " use the same nodeid.", []));
        else ids[v.nodeid] = label;
        if (isV3 && !v.name) out.push(finding("warning", null, "Node " + label + " has no name", "pcs on RHEL 8+ expects a name: for every node.", []));
        if (v.name) {
          if (names[v.name]) out.push(finding("critical", null, "Duplicate node name " + v.name, "Two node blocks use the same name.", []));
          names[v.name] = true;
        }
        var links = 0;
        Object.keys(v).forEach(function (k) {
          var lm = /^ring(\d+)_addr$/.exec(k);
          if (!lm) return;
          links++;
          if (addrs[v[k]]) out.push(finding("critical", null, "Address " + v[k] + " is used twice", "Used by " + addrs[v[k]] + " and " + label + ".", []));
          addrs[v[k]] = label;
        });
        linkCounts.push(links);
      });
      var minLinks = Math.min.apply(null, linkCounts);
      if (minLinks < 2) {
        out.push(finding("warning", "corosync-links", "Only one cluster network link",
          "With a single link, one switch port, cable or NIC failure splits the cluster and triggers fencing. " +
          (isV3 ? "knet supports up to 8 links (ring0_addr ... ring7_addr) with automatic failover." : "corosync 2 supports a redundant ring (rrp_mode: passive) with ring1_addr."),
          [isV3 ? "pcs cluster link add <node1>=<addr> <node2>=<addr> ...   # RHEL 8.1+, cluster can stay up" : "# add ring1_addr to every node and rrp_mode: passive to totem, then restart the cluster"]));
      }
      if (new Set(linkCounts).size > 1) {
        out.push(finding("critical", "corosync-links", "Nodes have different numbers of links",
          "Every node must define the same ringX_addr entries.", []));
      }
    }

    // ---- quorum
    if (!quorum) {
      out.push(finding("critical", "quorum", "No quorum section", "Add quorum { provider: corosync_votequorum } - without it Pacemaker has no quorum information.", []));
    } else {
      var qv = quorum.values;
      if ((qv.provider || "") !== "corosync_votequorum") {
        out.push(finding("critical", "quorum", "quorum.provider is not corosync_votequorum", "Found '" + (qv.provider || "(missing)") + "'.", []));
      }
      var twoNode = yes(qv.two_node);
      if (twoNode && nodeCount !== 2) {
        out.push(finding("critical", "quorum", "two_node: 1 with " + nodeCount + " nodes",
          "two_node only makes sense for exactly two nodes. With more nodes it breaks normal quorum math.", ["# remove two_node from the quorum section"]));
      }
      if (twoNode && qv.wait_for_all !== undefined && !yes(qv.wait_for_all)) {
        out.push(finding("critical", "quorum", "two_node is on but wait_for_all is explicitly off",
          "two_node lets a single node keep quorum. wait_for_all (on by default with two_node) stops a freshly booted node from starting resources before it has seen its peer. Turning it off allows both nodes to start services at the same time after a network split at boot: a split-brain.",
          ["# delete the wait_for_all: 0 line (two_node enables it automatically)", "# make sure fencing works and add a fence delay (pcmk_delay_base / priority-fencing-delay)"]));
      }
      if (nodeCount === 2 && !twoNode && !hasQdevice) {
        out.push(finding("critical", "quorum", "Two-node cluster without two_node or qdevice",
          "With 2 votes, losing one node also loses quorum, so the surviving node stops all resources. Set two_node: 1 or add a quorum device.",
          ["pcs quorum update two_node=1   # needs the cluster stopped", "pcs quorum device add model net host=<qnetd-host> algorithm=ffsplit   # alternative"]));
      }
      if (twoNode && hasQdevice) {
        out.push(finding("critical", "quorum", "two_node and a quorum device are both configured",
          "These are mutually exclusive: with a qdevice the third vote replaces two_node.", ["# remove two_node from the quorum section"]));
      }
      if (twoNode && nodeCount === 2 && !hasQdevice) {
        out.push(finding("info", "quorum", "Two-node cluster: fencing is your tie-breaker",
          "With two_node both nodes keep quorum after a split, so they race to fence each other. Add a fence delay on one node (pcmk_delay_base on its fence device, or priority-fencing-delay) so the race has a predictable winner.",
          ["pcs stonith update <fence-device-of-preferred-node> pcmk_delay_base=10s"]));
      }
      if (nodeCount > 2 && nodeCount % 2 === 0 && !hasQdevice && !yes(qv.auto_tie_breaker)) {
        out.push(finding("info", "quorum", nodeCount + " nodes (even number) without a tie-breaker",
          "A clean 50/50 split leaves no partition with quorum. Consider a quorum device or auto_tie_breaker.", []));
      }
      if (yes(qv.last_man_standing)) {
        out.push(finding("info", "quorum", "last_man_standing is enabled",
          "Expected votes shrink as nodes leave (after last_man_standing_window). Make sure this is intentional and that wait_for_all is on.", []));
      }
      if (hasQdevice) {
        var dv = hasQdevice.values;
        var net = section(hasQdevice, "net");
        if ((dv.model || "") !== "net") out.push(finding("warning", "quorum", "Quorum device model is '" + (dv.model || "(missing)") + "'", "RHEL supports model: net (corosync-qnetd).", []));
        if (!net || !net.values.host) out.push(finding("critical", "quorum", "Quorum device has no net { host }", "The qdevice does not know where corosync-qnetd runs.", []));
      }
    }

    // ---- logging
    if (logging) {
      var lv = logging.values;
      if (yes(lv.to_logfile) && !lv.logfile) out.push(finding("warning", null, "to_logfile is on but no logfile is set", "Set logfile: /var/log/cluster/corosync.log.", []));
      if (yes(lv.debug)) out.push(finding("warning", null, "Debug logging is on", "corosync debug logging is very verbose and can fill /var. Turn it off after troubleshooting.", []));
      if (!yes(lv.timestamp) && yes(lv.to_logfile)) out.push(finding("info", null, "Log timestamps are off", "timestamp: on makes the logfile much easier to correlate with Pacemaker logs.", []));
    }

    var order = { critical: 0, warning: 1, info: 2, ok: 3 };
    out.sort(function (a, b) { return order[a.severity] - order[b.severity]; });
    if (!out.some(function (f) { return f.severity === "critical" || f.severity === "warning"; })) {
      out.unshift(finding("ok", null, "No problems found", "The configuration looks consistent.", []));
    }
    return {
      findings: out,
      summary: {
        generation: generation,
        transport: transport || "(default)",
        clusterName: tv.cluster_name || null,
        nodes: nodeCount,
        links: linkCounts.length ? Math.min.apply(null, linkCounts) : 0,
        token: tv.token ? parseInt(tv.token, 10) : null,
        quorumDevice: !!hasQdevice,
        twoNode: quorum ? yes(quorum.values.two_node) : false
      }
    };
  }

  var api = { parse: parse, analyze: function (text) { return analyze(parse(text)); } };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  root.SP = root.SP || {};
  root.SP.corosyncCheck = api;
})(typeof window !== "undefined" ? window : globalThis);
