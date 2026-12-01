# proxy-rules

每日通过 GitHub Actions 自动同步上游 **MetaCubeX (`meta-rules-dat@meta`)** 与 **Anti-AD**，统一产出三端同源规则文件并发布到 `release` 分支（所有目录与规则文件名均采用纯小写）：

- `clash/*.mrs`：Clash / Stash 原生二进制规则集（16 个）
- `quantumultx/*.list`：Quantumult X 原生规则集（13 个，内置 `direct` / `reject` / `proxy` 默认策略）
- `loon/*.list`：Loon 原生规则集（13 个，`DOMAIN` / `DOMAIN-SUFFIX` / `IP-CIDR,no-resolve`）
- `adguard/anti-ad.txt`：AdGuardHome 原生去广告规则（`||domain^` 格式，与 Anti-AD 同源）

## 拉取地址（国内推荐 jsDelivr）

- **Clash / Stash**：
  `https://testingcf.jsdelivr.net/gh/onlyshenmin/proxy-rules@release/clash/<name>.mrs`
- **Quantumult X**：
  `https://testingcf.jsdelivr.net/gh/onlyshenmin/proxy-rules@release/quantumultx/<name>.list`
- **Loon**：
  `https://testingcf.jsdelivr.net/gh/onlyshenmin/proxy-rules@release/loon/<name>.list`
- **AdGuardHome**：
  `https://testingcf.jsdelivr.net/gh/onlyshenmin/proxy-rules@release/adguard/anti-ad.txt`
