# untrusted-rop — Linux ユーザー空間プロセスの ROP 検知デモ

旧 `examples/telnet-rop/` は脆弱コードを **eapp 内**に置いていたが、
本研究の脅威モデル(=untrusted Linux 側で起きる ROP を SM 経由で
検知する)では脆弱コードは **enclave の外**に置く必要がある。
本ディレクトリはその移植版。

## 構成

| ファイル | 役割 |
|---------|------|
| `vuln/server.c` | TCP 17777 で待ち受ける Linux daemon。`handle()` 内の `char buf[64]` に対して `read(fd, buf, 4096)` する古典的な stack overflow を持つ |
| `exploit.py` | pwntools 不要の最小 Python。`rop_step` を `CHAIN_LEN` 回連結し最後に `win()` へ jump するチェーンを送る |
| `CMakeLists.txt` | cross compile + `.ke` パッケージ生成 |

`vuln-server` 起動時 stderr に `rop_step` / `win` のアドレスが
出力されるので、`exploit.py` の `ROP_STEP` / `WIN` を更新する。

## 攻撃フロー(全体)

```
[exploit.py]                 [vuln-server (Linux U-mode)]
   |                             |
   |-- TCP payload ------------->|
   |                             | handle() reads 4 KiB into 64-B buf
   |                             | overflow rewrites saved ra → rop_step
   |                             |
   |                             | handle() ret  -> rop_step (1 ret)
   |                             | rop_step ret  -> rop_step (1 ret)
   |                             | ...                           (CHAIN_LEN times)
   |                             | rop_step ret  -> win
   |                             | win prints + pause()
   |                             |
                                  ↓
              [CTR HW recording all those RETURN entries]
                                  ↓
              M-mode timer hook (SM) ← 100Hz snapshot ring
                                  ↓
              [monitor-rop enclave] reads ring via SBI 3007
              local ROP analysis → ret_count >> call_count
              attest_enclave with verdict=ROP_DETECTED
                                  ↓
              [host / verifier] receives Ed25519-signed report
```

## ステップ

QEMU 上で(`make run` 後 ssh で root login):

```sh
modprobe keystone-driver

# 1) パッケージ展開
mkdir -p /tmp/rop && rm -rf /tmp/rop/pkg
/usr/share/keystone/examples/untrusted-rop.ke --target /tmp/rop/pkg
cd /tmp/rop/pkg
ls    # vuln-server, exploit.py, README.md

# 2) daemon 起動 → アドレスを記録
./vuln-server &
# stderr: [daemon] rop_step=0x... win=0x... (port 17777)

# 3) exploit.py の ROP_STEP / WIN を上の値に書き換え

# 4) 攻撃を撃つ
python3 exploit.py
# daemon 側: *** ROP REACHED win() ***  (そのまま pause で待機)

# 5) 直後に monitor-rop を起動(CTR ring がまだ覚えてるうちに)
mkdir -p /tmp/mon && rm -rf /tmp/mon/pkg
/usr/share/keystone/examples/monitor-rop.ke --target /tmp/mon/pkg

# 6) 署名付きレポートを確認
cat /tmp/mon/pkg/report.json | head
# Verdict: raw evidence signed (verdict pending CFG verification)
# Phase 4 以降は SM/eapp は judgement を出さず、verifier 側で CFG 照合する。
# Phase 6 までの暫定動作として monitor-rop は raw trace + WRPTR を含む
# 署名済みレポートを返すだけになる。
```

## 既知の限界 / 次の改善

> **検知ロジックは heuristic ベース**: 現状の検知は `near_run >= 5`
> (同一 from-PC からの連続 RETURN)という demo-tuned ヒューリスティック
> に依存している。これを CFG ベースの厳密検証に置き換える計画は
> [`docs/cfa-design.md`](../../docs/cfa-design.md) を参照(Phase 4〜7)。

1. **タイミング**: CTR は per-CPU で 256 entry / 約 25μs で一周。
   exploit と monitor-rop の起動間隔が長いと、daemon の ROP 痕跡が
   他プロセスの分岐で上書きされる。`win()` で `pause()` してプロセス
   を生かすことで一定の時間 latch される。

2. **satp フィルタ未実装**: SM ring には全 U-mode プロセスの分岐が
   混在する。monitor-rop は最近の snapshot を返してもらうだけなので
   daemon 以外の snapshot がヒットすると false negative になる可能性。
   `docs/untrusted-rop-design.md` §8 の satp フィルタ実装が次の改善
   ポイント(CFA 化と合わせて Phase 4 で対応予定)。

3. **Linker relax 起因のアドレス変動**: `rop_step` / `win` のアドレス
   はビルドのたびに変わりうる。`exploit.py` の定数を毎回更新する必要
   がある(daemon の stderr で確認できるので運用上は許容)。
   CFA 化後は binary hash + CFG が attestation に同梱されるので、
   verifier 側で symbol→addr の解決を自動化できる。

4. **gadget 単独**: 現在のチェーンは `rop_step` と `win` だけ。
   実用的な ROP は register 操作 / syscall 呼び出しなどを含むが、
   検知側は分岐パターンだけ見るので、単純チェーンでも検知の論証
   としては成立する。CFA 化すれば任意の gadget 構成でも CFG 違反
   として検出できる。

5. **検知ロジックの脆さ**: `near_run >= 5` は本 demo の `rop_step`
   gadget(同一 callsite からの直接 ret 連発)に合わせて調整した値。
   forwarding gadget や stack pivot を含む実ROP は逃れられる。
   詳細と恒久対策は `docs/cfa-design.md` を参照。
