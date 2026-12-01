# proxy-rules

每日通过 GitHub Actions 自动同步上游 **MetaCubeX (`meta-rules-dat@meta`)** 与 **Anti-AD**，统一产出三端同源规则文件并发布到 `release` 分支：

- `mihomo/*.mrs`：Mihomo / Clash Mi / Stash 原生二进制规则集（16 个）
- `qx/*.list`：Quantumult X 原生规则集（13 个，内置 `direct` / `reject` / `proxy` 默认策略）
- `loon/*.list`：Loon 原生规则集（13 个，`DOMAIN` / `DOMAIN-SUFFIX` / `IP-CIDR,no-resolve`）

## 拉取地址（国内推荐 jsDelivr）

- **Mihomo / Stash**：
  `https://testingcf.jsdelivr.net/gh/onlyshenmin/proxy-rules@release/mihomo/<name>.mrs`
- **Quantumult X**：
  `https://testingcf.jsdelivr.net/gh/onlyshenmin/proxy-rules@release/qx/<Name>.list`
- **Loon**：
  `https://testingcf.jsdelivr.net/gh/onlyshenmin/proxy-rules@release/loon/<Name>.list`
