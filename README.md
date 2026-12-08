# cluster-tools

[English](#english) | [中文](#中文)

## English

Dependency-free JavaScript analyzers for Pacemaker / Corosync clusters, the engine behind the free tools on **[sysadminplaybook.com](https://sysadminplaybook.com/tools/)**:

| File | What it does |
|---|---|
| `src/pcs-status.js` | Parses `pcs status` / `pcs status --full` / `crm_mon -1` and reports UNCLEAN or OFFLINE nodes, lost quorum, stopped or failed fence devices, pending/failed fencing, failed resource actions, INFINITY fail-counts, `pingd=0`, maintenance mode and daemon problems. |
| `src/corosync-check.js` | Parses `corosync.conf` and reports quorum mistakes (`two_node` + `wait_for_all: 0`, wrong node count, qdevice conflicts), single-link clusters, unencrypted traffic, risky `token`/`consensus`, duplicate node ids or addresses, and logging issues. |

Use them online at <https://sysadminplaybook.com/tools/>: everything runs in your browser and nothing is uploaded.

### Tested against real output

`tests/fixtures/samples/` holds output captured from lab clusters with real fencing (IPMI simulator) and deliberately triggered failures:

| Platform | Pacemaker | pcs | corosync |
|---|---|---|---|
| CentOS 7 (RHEL 7) | 1.1.23 | 0.9 | 2.x |
| AlmaLinux 8.10 (RHEL 8) | 2.1.7 | 0.10.18 | 3.x |
| AlmaLinux 9.8 (RHEL 9) | 2.1.10 | 0.11.11 | 3.1.10 |
| AlmaLinux 10.3 (RHEL 10) | 3.0.3 | 0.12.3 | 3.x |

```bash
node --test tests/tools.test.js   # Node.js 18+, no npm install needed
```

### Use as a library

```js
const pcs = require("./src/pcs-status.js");
const findings = pcs.analyze(pcs.parse(text));   // [{severity, topic, title, detail, fix: [...]}]

const coro = require("./src/corosync-check.js");
const { findings: f2, summary } = coro.analyze(confText);
```

In a browser both files attach to `window.SP` (`SP.pcsStatus`, `SP.corosyncCheck`).

### Limitations

`pcs status` does not show everything: `stonith-enabled=false`, constraint logic and agent internals are invisible to it. Findings are advice, not a guarantee; validate on a non-production cluster first.

License: MIT.

## 中文

Pacemaker / Corosync 叢集的零相依 JavaScript 分析器，也是 **[sysadminplaybook.com](https://sysadminplaybook.com/tools/)** 免費工具的核心：

- `src/pcs-status.js`：解析 `pcs status`（含 `--full`、`crm_mon -1`），找出 UNCLEAN/OFFLINE 節點、失去 quorum、fence 裝置停止或失敗、fencing 卡住或失敗、Failed Resource Actions、fail-count=INFINITY、`pingd=0`、維護模式、服務未啟動等問題。
- `src/corosync-check.js`：解析 `corosync.conf`，找出 quorum 設定錯誤（`two_node` 配 `wait_for_all: 0`、節點數不符、qdevice 衝突）、只有單一網路連線、未加密、`token`/`consensus` 不當、nodeid 或位址重複、log 設定問題。

線上版：<https://sysadminplaybook.com/tools/>，全部在瀏覽器內執行，不會上傳任何資料。

測試樣本取自實驗叢集（CentOS 7、AlmaLinux 8.10 / 9.8 / 10.3），包含真實 fence（IPMI 模擬器）與刻意製造的故障，版本對照見上方英文表格。執行測試只需 Node.js 18 以上：`node --test tests/tools.test.js`，不需 `npm install`。

### 版本相容性與搬移注意事項

- 分析對象：RHEL 7/8/9/10（Pacemaker 1.1、2.x、3.x；corosync 2、3）。
- 執行環境：任何現代瀏覽器，或 Node.js 18+（使用內建 `node:test`）。
- 無任何第三方套件，複製 `src/` 兩個檔案即可在其他專案使用。
- 本 repo 是 `sysadminplaybook/site`（私有）裡工具程式的公開鏡像；修改請先在網站 repo 進行再同步過來。

授權：MIT。
