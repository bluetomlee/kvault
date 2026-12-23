# 把 kvault 接入现有服务

本文说明怎样让已有的后端服务和 agent 平台通过 kvault 使用上游凭证，并做成一个可以随时关掉的开关。文中的服务名、域名和网段都是示意。

## 开关原理

kvault 按**目标域名**接管凭证，不需要调用方配合，所以业务代码通常不用改。开和关只差两样配置：

| | 关闭 | 开启 kvault |
|---|---|---|
| 流量 | 直连上游 | `HTTPS_PROXY` 指向 kvault，`SSL_CERT_FILE` 信任 kvault 的 CA |
| 密钥 | 服务配置里是真实值 | 服务配置里是任意占位值，真实值只在 kvault 里 |

服务拿着占位值照常发请求（包括照常签名），kvault 在出口把它换成真的。用 kustomize 的话，建议做成单独的 overlay：套上就是开启，换回原 overlay 就是回滚。

接入前先核对两点：

- 服务的 HTTP 客户端跟随 `HTTPS_PROXY`。Go 的默认 transport 会跟随；自定义 `Transport` 需要设 `ProxyFromEnvironment`。
- 服务能信任额外的 CA。Linux 上的 Go 程序认 `SSL_CERT_FILE`；其他语言用到的变量见 `kvault env` 的输出。

## 能直接接的凭证

| 类型 | 做法 |
|---|---|
| 固定的 API key | 按域名注入请求头，例如 `--header Authorization --format 'Bearer {}'` 或 `--header x-api-key` |
| AWS SigV4（如 Bedrock） | `--kind sigv4`。服务用占位密钥照常签名，kvault 丢弃后用真密钥重签。每个 region 一条 |
| HMAC 签名 | `--kind hmac`，用模板描述签名内容 |
| WebSocket | 密钥创建时加 `--allow-websocket`。握手时注入凭证，之后透传且不脱敏 |

```sh
kvault secret set llm --host api.llm.example.com --header Authorization --format 'Bearer {}'

echo '{"access_key_id":"AKIA...","secret_access_key":"...","region":"us-east-1","service":"bedrock"}' \
  | kvault secret set bedrock-use1 --kind sigv4 --host bedrock-runtime.us-east-1.amazonaws.com
```

每个服务进程发一个 agent 令牌，只授权它用得到的密钥，并绑定到它所在的网段。令牌默认 24 小时过期；长期令牌需要显式加 `--no-expiry`，或者由部署流程定期重发：

```sh
kvault agent add backend --allow llm,bedrock-use1 --rate 600/m --source 10.42.0.0/16 --no-expiry
```

集群内部的调用（数据库、内网服务）放进 `NO_PROXY`，不经过 kvault。

## 沙箱里的 agent

能访问公网、又从环境变量里拿到真实密钥的 agent 风险最高：一次提示词注入就能把密钥带走。目标形态是沙箱只拿到一个本轮有效的 `kva_` 令牌和代理地址。

给平台的 worker 发一个带 `--can-mint` 的令牌。每轮任务开始时调 `POST /v1/sessions`，签一个几分钟有效、绑定沙箱地址的会话令牌；结束时用 `DELETE /v1/sessions/<id>` 撤销。

## 接不了、需要另外处理的

- **绕过代理的客户端**，例如用 uTLS 模拟指纹或固定证书的线路。
- **由服务自己刷新的 OAuth 凭证。** 把 refresh token 交给 kvault（`--kind oauth`）之后，服务手里只剩占位值，它自己的刷新流程会失败，需要改代码关掉。
- **大量按用户区分的凭证。** 一个域名下每个用户一条密钥时，每条都要单独创建，并在请求头里用 `{{kvault:名字}}` 指明。kvault 目前只能用命令行管理密钥，没有管理 API。
- **进程内使用的密钥**，例如数据库密码、数据加密密钥、签发自家令牌的密钥。它们不是发给上游的凭证，应该用 KMS 或 Secret 加密来管理。

## Kubernetes 部署示意

下面的清单只说明结构，没有在真实集群里验证过。镜像需要自己构建。

```yaml
apiVersion: apps/v1
kind: Deployment
metadata: {name: kvault, namespace: kvault}
spec:
  replicas: 1                             # 目前不支持多副本
  selector: {matchLabels: {app: kvault}}
  template:
    metadata: {labels: {app: kvault}}
    spec:
      containers:
      - name: keeper                      # 持有主密钥，只听 unix socket
        image: kvault:dev
        args: [keeper, --socket, /run/kvault/keeper.sock, --socket-mode, "660"]
        env:
        - {name: KVAULT_HOME, value: /data}
        - {name: KVAULT_MASTER_KEY, valueFrom: {secretKeyRef: {name: kvault-master, key: key}}}
        securityContext: {runAsUser: 10001, runAsGroup: 10002, readOnlyRootFilesystem: true}
        volumeMounts:
        - {name: data, mountPath: /data}
        - {name: sock, mountPath: /run/kvault}
      - name: front                       # 面向服务，不持有主密钥
        image: kvault:dev
        args: [front, --listen, ":7979", --keeper, /run/kvault/keeper.sock,
               --ca-dir, /ca, --tls-name, kvault.kvault.svc]
        securityContext: {runAsUser: 10003, runAsGroup: 10002, readOnlyRootFilesystem: true}
        ports: [{containerPort: 7979}]
        volumeMounts:
        - {name: ca, mountPath: /ca, readOnly: true}
        - {name: sock, mountPath: /run/kvault}
      volumes:
      - {name: data, persistentVolumeClaim: {claimName: kvault-data}}
      - {name: ca, secret: {secretName: kvault-ca}}     # kvault init 生成的 ca.crt 和 ca.key
      - {name: sock, emptyDir: {medium: Memory}}
```

两个容器用不同的用户、同一个组，共享一个内存卷放 socket。front 读不到 `/data`，也拿不到主密钥。

给业务 Deployment 打的补丁：

```yaml
- op: add
  path: /spec/template/spec/containers/0/env/-
  value: {name: HTTPS_PROXY, valueFrom: {secretKeyRef: {name: kvault-agent-backend, key: proxy-url}}}
- op: add
  path: /spec/template/spec/containers/0/env/-
  value: {name: NO_PROXY, value: ".svc,.cluster.local,10.0.0.0/8"}
- op: add
  path: /spec/template/spec/containers/0/env/-
  value: {name: SSL_CERT_FILE, value: /etc/kvault/ca-bundle.pem}
```

`proxy-url` 的值形如 `https://kvault:kva_...@kvault.kvault.svc:7979`。`ca-bundle.pem` 是系统根证书加 kvault CA，`kvault env` 会生成，需要另外挂载进业务容器。

主密钥放 Kubernetes Secret 只是起步做法。更稳妥的是 `kvault init --key command`，由 `KVAULT_KEY_COMMAND` 调云 KMS 解密。

## 建议的接入顺序

1. 先接一两条固定的 API key。改动最小，用来验证开关和回滚。
2. 再接需要签名的上游（SigV4、HMAC）。
3. 然后让沙箱 agent 改用每轮签发的会话令牌。这一步收益最大，通常需要改平台代码。
4. 最后处理 OAuth 凭证托管。
