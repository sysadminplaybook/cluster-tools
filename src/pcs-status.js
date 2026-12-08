/*
 * pcs status analyzer - runs entirely in the browser, nothing is uploaded.
 * Parses `pcs status` / `pcs status --full` / `crm_mon -1` output from
 * Pacemaker 1.1 (RHEL 7), 2.x (RHEL 8/9) and 3.x (RHEL 10) and reports problems.
 * Exposed as SP.pcsStatus in the browser and as a CommonJS module for tests.
 */
(function (root) {
  "use strict";

  var SECTION_HEADERS = [
    [/^Cluster Summary:/i, "summary"],
    [/^Node List:/i, "nodes"],
    [/^Full List of Resources:/i, "resources"],
    [/^Failed Resource Actions:/i, "failed"],
    [/^Failed Fencing Actions:/i, "failedFencing"],
    [/^Pending Fencing Actions:/i, "pendingFencing"],
    [/^Fencing History:/i, "fencingHistory"],
    [/^Migration Summary:/i, "migration"],
    [/^Node Attributes:/i, "attributes"],
    [/^Daemon Status:/i, "daemons"],
    [/^PCSD Status:/i, "pcsd"],
    [/^Tickets:/i, "tickets"],
    [/^WARNINGS?:/i, "warnings"],
    [/^Online:\s*\[/i, "nodes"],          // RHEL 7 has no "Node List:" header
    [/^OFFLINE:\s*\[/i, "nodes"]
  ];

  var STATE_WORDS = /^(Started|Stopped|FAILED|Starting|Stopping|Promoted|Unpromoted|Master|Slave|Promoting|Demoting|Migrating|Restarting|Moving|Reloading|Recovering|Blocked|Unknown)$/i;

  function bracketList(s) {
    var m = /\[\s*([^\]]*)\]/.exec(s);
    return m ? m[1].split(/\s+/).filter(Boolean) : [];
  }

  function parse(text) {
    var r = {
      clusterName: null, dc: null, quorum: "unknown", dcVersion: null,
      maintenanceMode: false, nodes: [], resources: [], cloneSummaries: [],
      failedActions: [], failedFencing: [], pendingFencing: [], fencingHistory: [],
      failCounts: [], attributes: [], daemons: [], pcsd: [], warnings: [],
      recognized: false
    };
    var lines = String(text || "").replace(/\r\n?/g, "\n").split("\n");
    var section = "summary";
    var currentNode = null;

    for (var i = 0; i < lines.length; i++) {
      var raw = lines[i];
      var line = raw.trim();
      if (!line) continue;
      var bare = line.replace(/^\*\s*/, "");

      var m;
      if ((m = /^Cluster name:\s*(\S+)/i.exec(line))) { r.clusterName = m[1]; r.recognized = true; continue; }
      if ((m = /Current DC:\s*(.*)$/i.exec(bare))) {
        r.recognized = true;
        var dcText = m[1];
        if (/^NONE/i.test(dcText)) r.dc = "NONE";
        else r.dc = dcText.split(/\s+/)[0];
        if (/partition WITHOUT quorum/i.test(dcText)) r.quorum = "without";
        else if (/partition with quorum/i.test(dcText)) r.quorum = "with";
        var v = /\(version ([^)]+)\)/.exec(dcText);
        if (v) r.dcVersion = v[1];
        continue;
      }
      if (/Resource management is DISABLED/i.test(line)) { r.maintenanceMode = true; continue; }

      var matched = false;
      for (var h = 0; h < SECTION_HEADERS.length; h++) {
        if (SECTION_HEADERS[h][0].test(bare)) {
          section = SECTION_HEADERS[h][1];
          r.recognized = true;
          matched = !/^(Online|OFFLINE):/i.test(bare);
          break;
        }
      }
      if (matched) continue;
      if (/^Full list of resources:/i.test(line)) { section = "resources"; continue; }

      switch (section) {
        case "nodes": parseNodeLine(bare, r); break;
        case "resources": parseResourceLine(bare, r); break;
        case "failed":
          if (/^\*/.test(line) || !r.failedActions.length) r.failedActions.push(parseFailedAction(bare));
          else r.failedActions[r.failedActions.length - 1].raw += " " + line;   // RHEL 7 wraps lines
          if (r.failedActions.length) refreshFailed(r.failedActions[r.failedActions.length - 1]);
          break;
        case "failedFencing": r.failedFencing.push(bare); break;
        case "pendingFencing": r.pendingFencing.push(bare); break;
        case "fencingHistory": r.fencingHistory.push(bare); break;
        case "migration":
          if ((m = /^Node:?\s+(\S+?)(?:\s+\(\d+\))?:?$/i.exec(bare))) { currentNode = m[1]; break; }
          if ((m = /^(\S+?):\s+migration-threshold=(\S+)\s+fail-count=(\S+)/i.exec(bare))) {
            r.failCounts.push({ node: currentNode, resource: m[1], threshold: m[2], count: m[3] });
          }
          break;
        case "attributes":
          if ((m = /^Node:?\s+(\S+?)(?:\s+\(\d+\))?:?$/i.exec(bare))) { currentNode = m[1]; break; }
          if ((m = /^(\S+)\s*:\s*(\S+)(?:\s*:\s*(.*))?$/.exec(bare))) {
            r.attributes.push({ node: currentNode, name: m[1], value: m[2], note: (m[3] || "").trim() });
          }
          break;
        case "daemons":
          if ((m = /^(\S+):\s*(\S+)\/(\S+)/.exec(bare))) r.daemons.push({ name: m[1], active: m[2], enabled: m[3] });
          break;
        case "pcsd":
          if ((m = /^(\S+):\s*(.+)$/.exec(bare))) r.pcsd.push({ node: m[1], state: m[2].trim() });
          break;
        case "warnings": r.warnings.push(bare); break;
        default: break;
      }
    }
    return r;
  }

  function parseNodeLine(bare, r) {
    var m;
    if ((m = /^(Online|OFFLINE|GuestOnline|RemoteOnline|RemoteOFFLINE|GuestOFFLINE|Standby|Maintenance):\s*\[/i.exec(bare))) {
      var state = m[1].replace(/^(Guest|Remote)/i, "").toLowerCase();
      bracketList(bare).forEach(function (n) { r.nodes.push({ name: n, state: state, raw: bare }); });
      return;
    }
    if ((m = /^Node\s+(\S+?)(?:\s+\(\d+\))?:\s*(.+)$/i.exec(bare))) {
      var desc = m[2].toLowerCase();
      var st = /unclean/.test(desc) ? "unclean"
        : /pending/.test(desc) ? "pending"
        : /standby/.test(desc) ? "standby"
        : /maintenance/.test(desc) ? "maintenance"
        : /offline/.test(desc) ? "offline"
        : /online/.test(desc) ? "online" : desc;
      r.nodes.push({ name: m[1], state: st, raw: bare });
    }
  }

  function parseResourceLine(bare, r) {
    var m = /^(\S+)\s+\(([^)]+)\):\s*(\S+)\s*(.*)$/.exec(bare);
    if (m && STATE_WORDS.test(m[3])) {
      var rest = m[4] || "";
      var flags = [];
      var fm = /\(([^)]*)\)\s*$/.exec(rest);
      if (fm) { flags = fm[1].split(/\s*,\s*/).map(function (f) { return f.toLowerCase(); }); rest = rest.slice(0, fm.index); }
      var agent = m[2];
      r.resources.push({
        id: m[1], agent: agent, stonith: /^stonith:/i.test(agent),
        state: m[3], node: rest.trim().split(/\s+/)[0] || null, flags: flags, raw: bare
      });
      return;
    }
    if ((m = /^(Started|Stopped|Promoted|Unpromoted|Masters|Slaves|FAILED)\s*(?:\(([^)]*)\))?:\s*\[/i.exec(bare))) {
      r.cloneSummaries.push({ state: m[1], nodes: bracketList(bare), raw: bare });
    }
  }

  var OPS = "start|stop|monitor|promote|demote|asyncmon|migrate_to|migrate_from|notify|probe|reload|meta-data|validate-all";

  function parseFailedAction(bare) {
    return { raw: bare };
  }

  function refreshFailed(fa) {
    var s = fa.raw;
    var m = new RegExp("^(\\S+?)_(" + OPS + ")_\\d+\\s+on\\s+(\\S+)").exec(s) ||
            new RegExp("^(\\S+)\\s+(?:\\S+-interval\\s+)?(" + OPS + ")\\s+on\\s+(\\S+)").exec(s);
    fa.resource = m ? m[1] : s.split(/\s+/)[0];
    fa.op = m ? (m[2] === "asyncmon" ? "monitor" : m[2]) : null;
    fa.node = m ? m[3] : null;
    var reason = /exitreason='([^']*)'/.exec(s);
    var paren = /could not be executed \(([^)]*)\)/.exec(s);
    var returned = /returned '([^']*)'/.exec(s);
    var rc = /'([^']+)' \((\d+)\)/.exec(s);
    fa.reason = (reason && reason[1]) || (paren && paren[1]) || (returned && returned[1]) || (rc && rc[1]) || "";
    fa.timedOut = /timed out/i.test(s);
    fa.notInstalled = /not installed|\(5\)/i.test(s);
    fa.notConfigured = /not configured|\(6\)/i.test(s);
  }

  // ------------------------------------------------------------ analysis

  function finding(severity, topic, title, detail, fix) {
    return { severity: severity, topic: topic, title: title, detail: detail, fix: fix || [] };
  }

  function isInfinity(v) {
    return /^(INFINITY|1000000)$/i.test(String(v));
  }

  function analyze(p) {
    var out = [];
    if (!p.recognized) {
      out.push(finding("info", null, "This does not look like pcs status output",
        "Paste the full output of `pcs status` or `pcs status --full`, including the Cluster Summary and Node List.",
        []));
      return out;
    }

    // Quorum and DC
    if (p.dc === "NONE") {
      out.push(finding("critical", "quorum", "No Designated Controller (DC)",
        "The cluster has not elected a DC, so it cannot make any decisions. This usually means corosync membership has not formed or the node is isolated.",
        ["corosync-cfgtool -s", "corosync-quorumtool -s", "journalctl -u corosync -u pacemaker --since -1h"]));
    }
    if (p.quorum === "without") {
      out.push(finding("critical", "quorum", "Partition WITHOUT quorum",
        "This partition does not have quorum. With the default no-quorum-policy=stop, it stops all resources it runs.",
        ["corosync-quorumtool -s", "pcs quorum status", "# check the network between nodes first; pcs quorum unblock is a last resort"]));
    }
    if (p.maintenanceMode) {
      out.push(finding("warning", "maintenance", "Cluster-wide maintenance mode is on",
        "Pacemaker will not start, stop, monitor or recover any resource. Failures are not detected while this is set.",
        ["pcs property config maintenance-mode", "pcs property set maintenance-mode=false   # when maintenance is finished"]));
    }

    // Nodes
    p.nodes.forEach(function (n) {
      if (n.state === "unclean") {
        out.push(finding("critical", "unclean-node", "Node " + n.name + " is UNCLEAN",
          "The cluster lost contact with " + n.name + " and cannot confirm it is down. Resources that ran there are blocked until fencing succeeds.",
          ["pcs stonith history show " + n.name, "pcs status --full   # look for Pending/Failed Fencing Actions",
           "pcs stonith confirm " + n.name + "   # ONLY after you physically verified the node is powered off"]));
      } else if (n.state === "offline") {
        out.push(finding("warning", "node-offline", "Node " + n.name + " is OFFLINE",
          "The node is not a member of the cluster. Its resources (if any) were moved or are stopped.",
          ["pcs cluster start " + n.name + "   # after finding out why it left", "journalctl -u corosync -u pacemaker --since -2h   # on " + n.name]));
      } else if (n.state === "standby") {
        out.push(finding("info", "maintenance", "Node " + n.name + " is in standby",
          "Standby nodes cannot run resources. This is normally intentional (patching, maintenance).",
          ["pcs node unstandby " + n.name + "   # when maintenance is done"]));
      } else if (n.state === "maintenance") {
        out.push(finding("info", "maintenance", "Node " + n.name + " is in maintenance mode",
          "Resources on this node are not monitored or recovered.", ["pcs node unmaintenance " + n.name]));
      } else if (n.state === "pending") {
        out.push(finding("warning", "node-offline", "Node " + n.name + " is pending",
          "The node is joining the cluster but has not finished. If this lasts more than a minute, check corosync on it.",
          ["corosync-cfgtool -s"]));
      }
    });

    // Fencing
    var fenceDevices = p.resources.filter(function (r) { return r.stonith; });
    var warnedNoStonith = p.warnings.some(function (w) { return /no stonith devices/i.test(w); });
    if (p.resources.length && !fenceDevices.length) {
      out.push(finding(warnedNoStonith ? "critical" : "warning", "no-stonith", "No fence (stonith) devices configured",
        "Without fencing the cluster cannot safely recover from a node failure. Red Hat does not support clusters without fencing.",
        ["pcs stonith list", "pcs stonith create <name> fence_ipmilan ip=<bmc-ip> username=<user> password=<pass> lanplus=1 pcmk_host_list=<node>"]));
    }
    fenceDevices.forEach(function (d) {
      if (/^(Stopped|FAILED)$/i.test(d.state) && d.flags.indexOf("disabled") === -1) {
        out.push(finding("critical", "fence-device", "Fence device " + d.id + " is " + d.state,
          "If a node needs to be fenced and this device is not running, recovery stops and the node becomes UNCLEAN. A stopped fence device usually means the agent cannot reach the BMC/PDU (network, credentials, lanplus, timeouts).",
          ["pcs stonith config " + d.id, "fence_ipmilan -a <ip> -l <user> -p <pass> -P -o status   # test the agent by hand",
           "pcs stonith cleanup " + d.id + "   # after fixing the cause"]));
      }
    });
    p.pendingFencing.forEach(function (f) {
      out.push(finding("critical", "failed-fencing", "Fencing is pending: " + f,
        "The cluster is trying to fence a node and has not succeeded yet. Nothing that depended on that node can recover until it does.",
        ["pcs stonith history show", "# check the fence device and the BMC/PDU of the target node"]));
    });
    p.failedFencing.forEach(function (f) {
      out.push(finding("critical", "failed-fencing", "Fencing failed: " + f,
        "A fencing attempt failed. The cluster will retry, and the target node stays UNCLEAN until one succeeds.",
        ["pcs stonith history show", "# test the fence agent by hand from the other node",
         "pcs stonith history cleanup   # only after the cause is fixed"]));
    });
    p.fencingHistory.forEach(function (f) {
      if (/successful|done/i.test(f) && /reboot|off/i.test(f)) {
        out.push(finding("info", "fenced-node", "A node was fenced: " + f,
          "Fencing worked, which is good, but something made the cluster fence this node. Find the cause in the logs of the surviving node around that time.",
          ["journalctl -u pacemaker -u corosync --since '<time before the fence>'", "grep -i 'fence\\|stonith\\|lost' /var/log/messages"]));
      }
    });

    // Resources
    p.resources.forEach(function (r) {
      if (r.stonith) return;
      var disabled = r.flags.indexOf("disabled") !== -1;
      if (/^FAILED$/i.test(r.state)) {
        out.push(finding("critical", "failed-action", "Resource " + r.id + " is FAILED" + (r.node ? " on " + r.node : ""),
          "The resource failed and could not be recovered (often a failed stop). If a stop failed and fencing is not working, the resource stays blocked.",
          ["pcs resource debug-start " + r.id + " --full   # run on the node, shows the agent's own error", "pcs resource cleanup " + r.id]));
      } else if (r.flags.indexOf("blocked") !== -1) {
        out.push(finding("critical", "failed-action", "Resource " + r.id + " is blocked",
          "Pacemaker will not touch this resource until the problem (usually a failed stop) is resolved.",
          ["pcs resource cleanup " + r.id + "   # after fixing the cause"]));
      } else if (/^Stopped$/i.test(r.state) && !disabled && !p.maintenanceMode) {
        out.push(finding("warning", "resource-stopped", "Resource " + r.id + " is Stopped but not disabled",
          "Pacemaker wants this resource running but cannot place it. Typical causes: fail-count reached the migration-threshold on every node, constraints that cannot be satisfied, or a dependency that is down.",
          ["crm_simulate -sL | grep -i " + r.id + "   # shows why it cannot be placed", "pcs constraint", "pcs resource failcount show " + r.id]));
      } else if (r.flags.indexOf("unmanaged") !== -1 && !p.maintenanceMode) {
        out.push(finding("warning", "maintenance", "Resource " + r.id + " is unmanaged",
          "The cluster will not start, stop or recover it.", ["pcs resource manage " + r.id]));
      } else if (r.flags.indexOf("unclean") !== -1) {
        // covered by the unclean node finding
      }
    });
    var disabledCount = p.resources.filter(function (r) { return r.flags.indexOf("disabled") !== -1; }).length;
    if (disabledCount) {
      out.push(finding("info", null, disabledCount + " resource(s) are disabled",
        "Disabled resources are stopped on purpose (target-role=Stopped). Ignore this if it is expected.", []));
    }

    // Failed actions
    p.failedActions.forEach(function (fa) {
      var isFence = fenceDevices.some(function (d) { return d.id === fa.resource; }) || /^fence|stonith/i.test(fa.resource);
      var current = p.resources.filter(function (r) { return r.id === fa.resource; })[0];
      var nowOk = current && /^(Started|Promoted|Unpromoted|Master|Slave)$/i.test(current.state);
      var what = (fa.op || "operation") + (fa.node ? " on " + fa.node : "");
      var detail;
      if (isFence && fa.timedOut) detail = "The fence agent timed out. It probably cannot reach the BMC/PDU (wrong IP, firewall, lanplus setting, or the BMC is down), or pcmk_*_timeout is too short.";
      else if (isFence) detail = "The fence agent returned an error. Check the device address, credentials and options by running the agent by hand.";
      else if (fa.notInstalled) detail = "The agent reports that something it needs is not installed on that node (exit code 5).";
      else if (fa.notConfigured) detail = "The agent reports a configuration error (exit code 6). Pacemaker will not retry this resource anywhere until it is fixed.";
      else if (fa.timedOut) detail = "The operation timed out. Either the service is genuinely slow or the operation timeout is too short.";
      else detail = "The " + (fa.op || "operation") + " failed" + (fa.reason ? " (" + fa.reason + ")" : "") + ".";
      if (nowOk) detail += " The resource is running now, so the cluster recovered, but the failure record stays until you clean it up.";
      out.push(finding(isFence ? "critical" : (nowOk ? "warning" : "critical"), isFence ? "fence-device" : "failed-action",
        "Failed action: " + fa.resource + " " + what + (fa.reason ? " - " + fa.reason : ""), detail,
        isFence ? ["pcs stonith config " + fa.resource, "pcs stonith cleanup " + fa.resource + "   # after fixing the cause"]
                : ["journalctl -u pacemaker --since -2h | grep -i " + fa.resource, "pcs resource cleanup " + fa.resource + "   # after fixing the cause"]));
    });

    // Fail counts at INFINITY ban the resource from the node
    p.failCounts.forEach(function (fc) {
      if (isInfinity(fc.count)) {
        out.push(finding("warning", "fail-count", fc.resource + " is banned from " + fc.node + " (fail-count=INFINITY)",
          "A start failure sets the fail-count to INFINITY by default (start-failure-is-fatal=true). The resource will not run on this node again until the fail-count is cleared.",
          ["pcs resource failcount show " + fc.resource, "pcs resource cleanup " + fc.resource + " node=" + fc.node + "   # RHEL 7: --node " + fc.node]));
      }
    });

    // Attributes
    p.attributes.forEach(function (a) {
      if (/^pingd?$/i.test(a.name) && a.value === "0") {
        out.push(finding("warning", "ping", "Node " + a.node + " lost connectivity (" + a.name + "=0)",
          "The ping resource cannot reach any of its targets from this node. If you have a location rule on pingd, resources will move away or stop.",
          ["pcs resource config ping   # check host_list", "ping -c3 <each host in host_list>   # from " + a.node]));
      }
    });

    // Daemons
    p.daemons.forEach(function (d) {
      if (d.active !== "active") {
        out.push(finding(d.name === "pcsd" ? "warning" : "critical", "daemons", d.name + " is " + d.active + " on this node",
          d.name === "pcsd" ? "pcsd is needed for most pcs commands that touch other nodes." : d.name + " must be running for this node to be a cluster member.",
          ["systemctl status " + d.name, "systemctl start " + d.name]));
      } else if (d.enabled !== "enabled" && d.name !== "pcsd") {
        out.push(finding("info", "daemons", d.name + " is not enabled at boot",
          "This is a common, deliberate choice (a fenced node then stays out of the cluster until an admin starts it). Make sure every node is configured the same way.",
          ["systemctl is-enabled corosync pacemaker"]));
      }
    });
    p.pcsd.forEach(function (n) {
      if (!/^online$/i.test(n.state)) {
        out.push(finding("warning", "daemons", "pcsd on " + n.node + ": " + n.state, "pcs cannot manage this node remotely.",
          ["systemctl status pcsd   # on " + n.node, "pcs host auth " + n.node]));
      }
    });
    p.warnings.forEach(function (w) {
      if (/no stonith devices/i.test(w)) return;
      out.push(finding("warning", null, "pcs warning: " + w, "", []));
    });

    var order = { critical: 0, warning: 1, info: 2, ok: 3 };
    out.sort(function (a, b) { return order[a.severity] - order[b.severity]; });
    if (!out.some(function (f) { return f.severity === "critical" || f.severity === "warning"; })) {
      out.unshift(finding("ok", null, "No problems found",
        "All nodes are online, nothing is failed and no fencing problems were reported.", []));
    }
    return out;
  }

  var api = { parse: parse, analyze: analyze };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  root.SP = root.SP || {};
  root.SP.pcsStatus = api;
})(typeof window !== "undefined" ? window : globalThis);
