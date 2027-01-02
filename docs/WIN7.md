# Windows 7 SP1 兼容版使用说明

主线版内核使用 Go 1.26 编译，仅支持 Windows 10 / 11（及 Win8/8.1）。**Windows 7 SP1 请按系统位数下载 Release 中的：**

- 完整版：`df5c-p2p-windows7-amd64.zip`（64 位） / `df5c-p2p-windows7-x86.zip`（32 位）
- 清爽版：`df5c-p2p-windows7-lite-amd64.zip`（64 位） / `df5c-p2p-windows7-lite-x86.zip`（32 位）

以上版本均独立使用 Go 1.20 编译内核，并附带对应位数的 `wintun.dll`。

## 必装前置补丁与运行库

使用前请**按顺序**安装以下微软官方前置补丁与运行库（缺一不可，安装补丁后建议重启一次电脑）：

1. **KB4490628（服务堆栈更新 SSU — 补丁安装器前置升级）**
   - 64 位（约 9.1 MB）：[KB4490628 (x64)](https://www.catalog.update.microsoft.com/Search.aspx?q=KB4490628+x64)
   - 32 位（约 4.0 MB）：[KB4490628 (x86)](https://www.catalog.update.microsoft.com/Search.aspx?q=KB4490628%20x86)
2. **KB4474419（SHA-2 代码签名支持 — 加载 `wintun.dll` 驱动必需）**
   - 64 位（约 53.3 MB）：[KB4474419 (x64)](https://www.catalog.update.microsoft.com/Search.aspx?q=kb4474419+x64)
   - 32 位（约 34.3 MB）：[KB4474419 (x86)](https://www.catalog.update.microsoft.com/Search.aspx?q=KB4474419+x86)
3. **.NET Framework 4.8（支持 Win7 SP1，界面运行库）** — 打开 `p2p-agent-gui.exe` 必需
   - [Microsoft .NET Framework 4.8 官方下载页（含离线安装包，通用 x64/x86）](https://dotnet.microsoft.com/en-us/download/dotnet-framework/net48)

> 提示：Win7 系统未内置 `ssh.exe`，如需连接 SSH，请在完整版「端口规则」或右键「自定义连接 / 添加专属应用」中指定 PuTTY / Xshell 等 SSH 客户端主程序。
