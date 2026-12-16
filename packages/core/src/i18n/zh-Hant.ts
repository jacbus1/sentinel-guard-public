// Modified for the public source edition, 2026-12-16. See NOTICE.
/** Traditional Chinese for the core. Keys are the English source text. */
import { addCatalog } from "../i18n.js";
import { HELP, NEXT_STEPS } from "../help.js";

addCatalog("zh-Hant", {
  "Module failed to start: {pkg}": "模組啟動失敗：{pkg}",
  "Use unique tokens of at least 32 characters.": "請使用各不相同、至少 32 字元的權杖。",
  "Use a loopback address for the gateway.": "請為閘道指定本機迴路位址。",
  [HELP]: `Sentinel {version}：保護本機、網站、程式碼和 AI 代理的防禦型安全系統。

用法：sentinel <指令> [選項]

設定
  init [--all | --host-guard --code-scan --agent-guard] [--dir <路徑>] [--force]
      寫入 sentinel.yaml、policies/default.yaml，以及含新權杖的 .env。
      不指定模組時，全部模組都會開啟。

執行
  start [--config sentinel.yaml] [--env-file .env] [--host 127.0.0.1] [--port 8787]
      啟動閘道和所有已開啟的模組。
  status                      顯示閘道狀態（需要管理員權杖）
  kill on|off [--reason 原因]  啟動或解除緊急停止
  approvals [list | approve <id> | deny <id>]

檢查
  audit verify [--file <audit.jsonl>]   檢查稽核記錄的雜湊鏈
  notify test [--severity high]         向所有已設定的管道發送測試警報
  policy check <event.json>             離線用政策評估一個事件

  version | help

語言：加上 --lang en 改回英文（也可設定 SENTINEL_LANG，或在 sentinel.yaml 寫 language:）。

常用選項：
  --config <檔案>    預設：$SENTINEL_CONFIG、./sentinel.yaml 或 ./sentinel/sentinel.yaml
  --env-file <檔案>  預設：設定檔旁邊的 .env
`,
  [NEXT_STEPS]: `下一步：
  1. 在 .env 填上 Telegram 和／或電郵設定（權杖已經為你產生）。
  2. 啟動：      sentinel start
  3. 測試警報：  sentinel notify test
  （在 repo 資料夾裡：npm start，以及 npm run sentinel -- notify test）
  .env 存有你的權杖，請不要公開。`,
  "Error: {message}": "錯誤：{message}",
  written: "已寫入",
  kept: "已保留",
  "added {items}": "已加入 {items}",
  "Sentinel initialised in {dir}": "Sentinel 已在 {dir} 完成設定",
  "Modules on: {list}": "已開啟的模組：{list}",
  "none (core only)": "沒有（只有核心）",
  running: "執行中",
  "enabled, arrives in phase {phase} ({status})": "已開啟，第 {phase} 階段推出（{status}）",
  "enabled, package {pkg} is not installed": "已開啟，但未安裝 {pkg}",
  "No admin token. Set SENTINEL_ADMIN_TOKEN (sentinel init writes one to .env).": "沒有管理員權杖。請設定 SENTINEL_ADMIN_TOKEN（sentinel init 會寫入 .env）。",
  "No adapter token. Set SENTINEL_ADAPTER_TOKEN (sentinel init writes one to .env).": "沒有接駁權杖。請設定 SENTINEL_ADAPTER_TOKEN（sentinel init 會寫入 .env）。",
  "Sentinel {version} gateway listening on {url}": "Sentinel {version} 閘道正在 {url} 監聽",
  "Warning: listening on {host}, not just this machine. Keep it behind a firewall or VPN.": "警告：正在 {host} 監聽，不只限於這部電腦。請放在防火牆或 VPN 後面。",
  policy: "政策",
  "audit log": "稽核記錄",
  "alerts via": "警報管道",
  "none configured (add Telegram or email to .env)": "未設定（在 .env 加上 Telegram 或電郵）",
  "KILL SWITCH IS ENGAGED: every agent action is denied": "緊急停止已啟動：所有代理操作都會被拒絕",
  "SENTINEL_ADMIN_TOKEN is not set": "未設定 SENTINEL_ADMIN_TOKEN",
  "Could not reach the gateway ({error}). Is `sentinel start` running?": "連不上閘道（{error}）。`sentinel start` 有在執行嗎？",
  "Gateway answered {status}: {error}": "閘道回應 {status}：{error}",
  "No alert channels configured. Fill in Telegram, email, webhook or WhatsApp settings in .env.": "未設定任何警報管道。請在 .env 填上 Telegram、電郵、webhook 或 WhatsApp 設定。",
  "Test alert from Sentinel": "Sentinel 測試警報",
  "If you can read this, alerts reach you.": "看到這則訊息，代表警報可以送到你手上。",
  sent: "已送出",
  "FAILED: {error}": "失敗：{error}",
  "Usage: {usage}": "用法：{usage}",
  "OK: {n} record(s), hash chain intact ({file})": "正常：{n} 筆記錄，雜湊鏈完整（{file}）",
  "BROKEN at line {line}: {error} ({n} good record(s) before it)": "第 {line} 行已損壞：{error}（之前有 {n} 筆正常記錄）",
  "Unknown command: {cmd}": "未知指令：{cmd}",
  "Kill switch engaged: all agent actions are blocked": "緊急停止已啟動：所有代理操作都被封鎖",
  "Kill switch released": "緊急停止已解除",
  "{action}: {what} by {agent} ({harness})": "{action}：{agent}（{harness}）的 {what}",
  "Approval id: {id}": "核准編號：{id}",
  allowed: "已允許",
  redacted: "已遮蔽",
  "needs approval": "需要核准",
  denied: "已拒絕",
  quarantined: "已隔離",
  CRITICAL: "嚴重",
  HIGH: "高",
  MEDIUM: "中",
  LOW: "低",
  "Hourly summary: {n} alert(s)": "每小時摘要：{n} 則警報",
  "Daily digest: {n} alert(s)": "每日摘要：{n} 則警報",
  "Source: {source}": "來源：{source}",
  "Time: {ts}": "時間：{ts}",
  "tool {tool} is denied for agent {agent}": "代理 {agent} 不可使用工具 {tool}",
  "tool {tool} is not in the allow list for agent {agent}": "工具 {tool} 不在代理 {agent} 的允許清單內",
  "{tool} is a high-risk tool and agent {agent} is not allowed to use it": "{tool} 是高風險工具，代理 {agent} 沒有使用權限",
  "default for tools without a role: {action}": "沒有角色設定的工具預設為：{action}",
  "agent {agent} needs approval for {tool}": "代理 {agent} 使用 {tool} 需要核准",
  "path traversal in {path}": "路徑跳出資料夾（path traversal）：{path}",
  "writing a protected file: {path}": "寫入受保護的檔案：{path}",
  "reading a protected file: {path}": "讀取受保護的檔案：{path}",
  "agent {agent} may not write outside {paths}": "代理 {agent} 不可在 {paths} 以外寫入",
  "outbound request without a readable destination": "對外請求沒有可辨識的目的地",
  "{host} is not in the network allow list for agent {agent}": "{host} 不在代理 {agent} 的網絡允許清單內",
  "outbound data contains secrets ({kinds})": "對外資料含有機密（{kinds}）",
  "model output contains secrets ({kinds})": "模型輸出含有機密（{kinds}）",
  "session read untrusted content and private data, so sending data out needs approval": "這個工作階段讀過不可信內容和私人資料，所以向外傳送資料需要核准",
  "rule {id}": "規則 {id}",
});
