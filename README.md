# ConfigProcessScript

参考 [Echsfxy](https://github.com/echs-top/proxy) 的规则分类方案，直接维护规则来源、配置脚本与个人功能；自动更新只处理规则数据。

## 使用

将下面的脚本地址添加到 Bettbox 的订阅覆写脚本中：

```text
https://raw.githubusercontent.com/ValoHalo/ConfigProcessScript/main/Script/mihomoScript.js
```

启用“AI固定出口”后，“AI”菜单只列出订阅中已有的美国、日本分组及其具体节点。首次使用时默认走美国分组；没有美国节点时走日本，两地都没有节点时跟随“代理连接”。要固定使用某个节点，可以直接在“AI”里选它。

代理页顺序按常用业务、地区/倍率分组、底层组排列：`代理连接` → `AI` → `TELEGRAM` → `Discord` → `Twitter` → `DLsite` → `EHentai` → `Media` → `GOOGLE` → `PikPak` → `FCM` → 地区与倍率分组 → `直接连接` → `代理DNS`。地区与倍率分组仅保留“最低延迟”自动选项及具体节点；QUIC 由 Bettbox 自身开关控制，不再单独生成“代理QUIC”组。

## 自动选点

全局、各地区和“其他节点”的“最低延迟”默认只选倍率不超过 1 倍的节点。没有数字标注的节点也可参与，名称含“高倍”的除外。组内只有高倍率节点时，自动选择会使用该组全部节点。手动选择始终保留全部候选。

“故障转移”优先从香港、新加坡、日本、美国和台湾选择符合倍率要求的节点。若这五个地区只有高倍率节点，就在这五个地区内放宽倍率限制。若这些地区都没有节点，则沿用全局“最低延迟”的候选范围。

“低倍率节点”收录不超过 0.5 倍的节点，“高倍率节点”收录超过 1 倍的节点。两组都在本组内自动测速。地区和倍率分组按需测速，节点提供器持续健康检查。倍率阈值和 60 毫秒的延迟容差在 `Rules/personal/settings.json` 的 `nodeGroups` 中设置。

## 服务分流

YouTube 和 Netflix 等视频服务共用“Media”分组。Google Drive 页面、文件下载和数据导出与其他 Google 服务共用“GOOGLE”。Discord 附件上传跟随 Discord。Google 推送跟随 FCM，默认直连。切换 FCM 出口后，推送域名仍通过直连 DNS 获取真实 IP。

Hugging Face、Ollama、LM Studio、Comfy、AnythingLLM 和 Envato 等站点走“代理连接”。Bing、Cloudflare 验证页和 hCaptcha 也走“代理连接”。Twitter 的域名和 IP 分别由 `twitter` 和 `twitter_ip` 规则集匹配。旧的 `safe` 和 `download` 合并规则集已移除。

OneDrive 和 Microsoft 不单独设组。商店首页和菜单（`storeedge.microsoft.com`）、已列出的微软登录入口和 OneDrive 文件主机都使用直连 DNS 和“直接连接”。文件主机列在 `Rules/personal/onedrive.list`，客户端和浏览器下载都适用。其他地址沿用通用规则，例如 `onedrive.live.com` 和 `skyapi.onedrive.live.com` 随“代理连接”；新的存储域名也按通用规则处理。

卡巴斯基官网、My Kaspersky 账户页、登录和官网 API，以及 Adobe 全系服务（Creative Cloud、Acrobat、登录与字体等）均使用“直接连接”和直连 DNS，域名清单见 `Rules/personal/extra-direct.list`。学术出版商与检索库直连清单见 `Rules/personal/academic-direct.list`。

Steam 不单独设组：商店、登录与社区通过通用规则走“代理连接”，而 CM 连接管理与游戏内容下载 CDN（`steamcontent.com`、`steamserver.net`、`api.steampowered.com`、`clientconfig.akamai.steamstatic.com` 等）列在 `Rules/personal/extra-direct.list` 直连并使用直连 DNS，便于客户端自动匹配大陆就近下载节点。

经大陆 IPv4 直连验证的下载主机列在 `Rules/personal/downloads.list`，按完整主机名匹配。范围包括 NVIDIA 驱动和 CUDA、Office 更新、Defender 病毒库、VS Code 和 Epic 安装包、PowerShell 的 NuGet 提供程序，以及 WSL 使用的 Ubuntu 镜像。

Windows 联网检测、Windows 和 Apple 时间同步、DigiCert 和 Sectigo 证书状态查询及吊销列表按清单中的完整主机名直连。个人直连清单统一使用 `personal-direct` 获取真实 IP，走直连 DNS，并跳过域名嗅探。

## DNS

代理 DNS 使用 Cloudflare 和 Google 的 DoH，直连 DNS 使用阿里 DNS 和 DNSPod 的 DoH。默认关闭 HTTP/3 优先，通用附加解析器列表为空。

订阅的节点 DNS 列表全是已识别的国内公共 DNS 时，改用上述直连 DoH，通过“直接连接”查询。每条节点专用策略单独判断。境外 DNS、私有 DNS、混合列表和节点 hosts 映射沿用订阅原有的处理方式。只提供节点解析策略时，使用策略中的解析器作为默认节点 DNS。订阅没有提供节点 DNS 或匹配策略时，脚本不另行添加。

修改脚本源码或个人设置后，运行 `npm run build` 生成发布脚本。

## 来源

- [echs-top/proxy](https://github.com/echs-top/proxy)
- [AIsouler/MyClash](https://github.com/AIsouler/MyClash)
- [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat)
- [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo)
