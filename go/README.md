# hoshi-sdk/go

零相依的 Go 套件。

```sh
go get github.com/hoshivel/hoshi-sdk/go
```

| 套件 | 用途 |
|---|---|
| `kit/logging` | 日誌輪替、保留、敏感欄位遮蔽、執行期層級 |
| `kit/lifecycle` | 啟動、訊號、關機步驟與建置識別 |
| `identity` | OpenID Connect client |
| `netpolicy` | 公開目的地與雲端 metadata IP 政策檢查 |

## `kit/logging`

```go
logger, err := logging.New(logging.Options{
    Level:      "info",
    Format:     "json",
    File:       "/var/log/example/example.log",
    MaxSizeMB:  64,
    RetainDays: 30,
    MaxFiles:   14,
})
if err != nil {
    return err
}
defer logger.Close()
```

- 安裝為預設 `slog` logger。
- 同時按檔案大小與 UTC 日期輪替。
- 遮蔽 password、secret、token、authorization、cookie 及常見變體。
- `SetLevel` 可在執行期調整層級。

## `kit/lifecycle`

```go
op := lifecycle.Begin(logger, "load configuration")
cfg, err := load()
if err != nil {
    return op.Fail(err)
}
op.OK("path", cfg.Path)

sd := lifecycle.BeginShutdown(logger, "signal")
sd.Step("drain connections", drain())
sd.Done()
```

正常停止使用 `BeginShutdown`（info）；由錯誤逼停使用 `BeginFailure`（error）：

```go
sd := lifecycle.BeginFailure(logger, "listener failed", err, "addr", addr)
sd.Step("database", db.Close())
sd.Done()
```

訊號：

```go
sigctx, stop := lifecycle.NotifySignals(ctx)
defer stop()
<-sigctx.Done()
lifecycle.BeginShutdown(logger, sigctx.SignalName())
```

`lifecycle.BuildOf()` 讀取 Go build info，可輸出 commit、build time 與 dirty 狀態：

```go
log.Info("starting", append([]any{"addr", addr}, lifecycle.BuildOf().LogAttrs()...)...)
```

值為 `<revision>`、`<revision>+dirty` 或 `unknown`。

## `identity`

```go
client := &identity.Client{
    Issuer:       "https://id.example.com",
    ClientID:     clientID,
    ClientSecret: clientSecret,
}

pkce, err := identity.NewPKCE()
if err != nil {
    return err
}
url, err := client.AuthorizeURL(ctx, identity.AuthorizeRequest{
    RedirectURI: "https://app.example.com/callback",
    Scopes:      []string{identity.ScopeOpenID, identity.ScopeProfile},
    State:       state,
    Nonce:       nonce,
    PKCE:        pkce,
})
```

callback：

```go
tok, err := client.Exchange(ctx, code, redirectURI, pkce.Verifier)
if err != nil {
    return err
}
id, err := client.VerifyIDToken(ctx, tok.IDToken, nonce)
```

- discovery 文件的 issuer 必須相符，且所有端點必須與 issuer 同 origin。
- `VerifyIDToken` 通過前不得使用 claim。
- 授權只檢查呼叫端自己定義的角色，不把供應者管理角色視為等價。

## `netpolicy`

```go
addr, err := netip.ParseAddr(host)
if err != nil {
    return err
}
if err := netpolicy.CheckPublic(addr); err != nil {
    return err
}
```

- 預設 `CheckPublic(addr)` 採嚴格公開網際網路政策：拒絕文件網段、IPv6 過渡前綴（NAT64、6to4、Teredo、IPv4-compatible、IPv4-translated）及內嵌非公開 IPv4 的 ISATAP 位址。
- 需要允許測試文件網段或已拆解並驗證內嵌 IPv4 的過渡前綴，或對特定私有／loopback 網段設定明示放行清單時，改用 `Evaluate(addr, netpolicy.Options{...})` 或 `Check(addr, opts)`；雲端 metadata 與硬封鎖網段永遠不可由 `AllowedCIDRs` 覆寫。

## 驗證

```sh
gofmt -l .
go build ./...
go vet ./...
go test -race ./...
```
