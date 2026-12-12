# Pages 构建与验证

Pages 后端位于 `functions/`，前端位于 `src/`。构建使用 Node.js 22 及以上，Wrangler 固定为 4.123.0。安装依赖和首次获取构建工具需要网络访问。

```sh
npm ci
npm test
npm run build:pages
npm run test:pages-build
```

`build:pages` 执行 TypeScript 检查及前端构建，再从 Functions 源码生成 `dist/_worker.js/index.js`。官方 `--minify` 参数会移除包含随机临时路径的生成注释，便于比较构建结果。`test:pages-build` 通过模拟供应商响应，检查生成 Worker 的输入校验、新旧响应契约及未知指标处理。静态资源、编译模块、凭据和缓存不进入版本控制。

Pages 接口支持可选的 `measurementSchema=2`。服务端访问第三方网站的时延只能描述服务端出站请求，无法代表被查 IP 的网络质量。因此，该契约将未测的 IPv4、IPv6、连接质量和综合分数返回为 `null`。前端显示未知，其他有证据的分项保留原有评分权重。旧格式请求继续受支持，新前端也会识别旧响应中的测量范围。发布时应同步更新前后端，并刷新已打开的旧页面。

浏览器的 HTTPS 出口比较只能说明两次请求所见出口是否相同，无法观测 DNS 解析器或证明 DNS 泄露。WebRTC 无响应、请求超时及缺少比较数据均表示未知。当前工具不提供对任意 IP 的完整吞吐量、丢包率或双栈可达性测量。

`server/` 是独立的原生 Express 后端，保留较早的接口和供应商实现。其网络字段来自服务端请求，新前端按未测处理。原生部署需要独立验证客户端 IP 提取、反向代理信任、数据源能力和限流。Pages 构建测试不覆盖这些部署条件，也不证明真实供应商始终可用。

构建命令依据 [Cloudflare Wrangler Pages 官方文档](https://developers.cloudflare.com/workers/wrangler/commands/pages/)。
