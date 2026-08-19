# Building Docs

```
sudo pip install -r requirements.txt
make html
```

# Local Hosting

You can locally host the built doc by running

```
python2 -m SimpleHTTPServer
```

or

```
python3 -m http.server
```

---

# Keystone 開発メモ

## Resale-CFA

- [`resale-cfa-v2.md`](./resale-cfa-v2.md) — 中古取引向けの新設計。
  悪意ある Linux の per-`satp` sampling は使わず、fresh nonce 後に
  vendor 測定済み診断 enclave を SM 所有 CTR transaction として完全採取する。
  購入時・購入後を同一 `policy_hash` で判定し、欠損は fail-closed にする。
- [`../tools/resale-cfa-model/`](../tools/resale-cfa-model/) — freshness、
  device/policy binding、CTR ring/drain、三値判定を検証する実行可能モデル。

## ビルド

### 基本ビルド（QEMU generic 64bit）

```sh
make -j$(nproc)
```

デフォルトは `KEYSTONE_PLATFORM=generic`, `KEYSTONE_BITS=64`。
ビルド成果物は `build-generic64/` 以下に出力される。

### プラットフォーム指定

```sh
make KEYSTONE_PLATFORM=generic KEYSTONE_BITS=64 -j$(nproc)   # QEMU 64bit（デフォルト）
make KEYSTONE_PLATFORM=generic KEYSTONE_BITS=32 -j$(nproc)   # QEMU 32bit
make KEYSTONE_PLATFORM=cva6 KEYSTONE_BITS=64 -j$(nproc)
make KEYSTONE_PLATFORM=hifive_unmatched KEYSTONE_BITS=64 -j$(nproc)
make KEYSTONE_PLATFORM=mpfs KEYSTONE_BITS=64 -j$(nproc)
```

### Buildroot の設定変更

```sh
make buildroot-configure   # Buildroot menuconfig
make linux-configure       # Linux kernel menuconfig
```

---

## QEMU での起動

```sh
make run
```

### オプション

| 変数 | デフォルト | 説明 |
|------|-----------|------|
| `QEMU_MEM` | `2G` | ゲストのメモリ量 |
| `QEMU_SMP` | `4` | CPUコア数 |
| `KEYSTONE_PORT` | `9821` | ホスト側のSSHフォワードポート |
| `QEMU_USE_BOOTROM` | `1` | `1` でカスタム bootrom (`bootrom.bin`) を使用、`0` でQEMUデフォルト |
| `QEMU_CTR_FLAGS` | `smstateen=true,...` | `-cpu` に渡すCPU拡張フラグ |

例:

```sh
QEMU_MEM=4G KEYSTONE_PORT=10022 make run
QEMU_USE_BOOTROM=0 make run   # デフォルトのQEMUリセットベクタを使う
```

---

## QEMU へのログイン

- **ユーザー**: `root`
- **パスワード**: `sifive`

SSH でのアクセス:

```sh
ssh root@localhost -p 9821
```

---

## QEMU の終了方法

ゲスト内から:

```sh
poweroff
```

またはQEMUコンソールから（ゲストがフリーズしているときなど）:

```
Ctrl-a x
```

---

## デバッグ

GDB デバッグ用に起動:

```sh
KEYSTONE_DEBUG=1 make run
```

別ターミナルで接続:

```sh
make debug-connect
```

GDBポートは `KEYSTONE_PORT + 1`（デフォルト: `9822`）。
