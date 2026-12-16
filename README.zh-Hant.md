# Sentinel Guard

[English](README.md)

Sentinel Guard 是供 AI 工具使用的本機政策閘道，支援人工審批、稽核紀錄、主機監察及離線程式碼檢查。首次試用建議由一名受信任的使用者操作，並使用模擬資料。

## 先啟動代理防護

使用已更新的 Node.js 22 或 24 及 npm。把整個壓縮檔解壓至可信任的目錄，從根目錄執行下列指令。

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm run build
npm run sentinel -- init --agent-guard --dir sentinel --lang zh-Hant
npm start
```

在同一目錄另開終端機，執行 `npm run sentinel -- status`。接入工具前先檢查 `sentinel/sentinel.yaml` 和 `sentinel/policies/default.yaml`，妥善保管自動產生的 `sentinel/.env`。整合工具只使用接駁權杖，管理員權杖用於審批和緊急停止。

## 試用本機工作流程

| 工作 | 指令 |
|---|---|
| 查看繁中說明 | `npm run sentinel -- help --lang zh-Hant` |
| 查看待審批項目 | `npm run sentinel -- approvals list` |
| 驗證稽核紀錄鏈 | `npm run sentinel -- audit verify` |
| 離線檢查可信任的本機目錄 | `npm run sentinel -- code scan examples --offline --no-tools` |
| 暫停代理操作 | `npm run sentinel -- kill on` |
| 核查後恢復 | `npm run sentinel -- kill off` |

按 Ctrl+C 關閉。增加模組時，修改 `modules` 內對應設定後重新啟動。初始化時若沒有選擇模組，會啟用全部三個模組。新設定請使用新目錄，更新前保留原有金鑰並核對設定差異。

- **代理防護** 檢查整合工具送入的事件。用戶端預設強制執行政策。觀察及建議模式在閘道離線時可能放行。Windows 的 MCP 啟動程式須用原生可執行檔，腳本應作為參數交給執行環境。
- **程式碼掃描** 預設使用內建本機檢查，查詢相依套件及外部工具均須另行啟用。請使用鎖定檔重建相同版本。
- **主機防護** 讀取本機狀態。服務探測須主動開啟，封鎖預設只模擬。只在你管理的機器與服務執行。

開發時執行 `npm run typecheck` 和 `npm test`。選用的 Compose 設定只在本機發布 8787 連接埠。容器只能看到容器內部環境，請保持網絡私有，切勿掛載 Docker 通訊端。本版已測試本機命令列流程。

[安全與私隱](SECURITY.zh-Hant.md) · [第三方聲明](THIRD_PARTY_NOTICES.zh-Hant.md) · [參與貢獻](CONTRIBUTING.zh-Hant.md) · [Apache-2.0](LICENSE) · [SBOM](sbom.cdx.json)
