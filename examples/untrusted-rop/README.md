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

# 5) monitor-rop を起動(CFG ベース検証, Phase 4〜7)
#    daemon の SHA3-256 と .text 範囲を OCALL で eapp に渡し、
#    SM の range filter で daemon 由来 snapshot を選んで署名する。
#    手動でやる場合は run-from-host.sh の中身を参照。
bash $KEYSTONE/examples/untrusted-rop/run-from-host.sh

# 6) ホスト側の標準 verifier で CFG 照合
#    expected_binary_hash と CFG (vuln-server.cfg.json) を突き合わせ、
#    観測 trace が CFG の合法 edge 集合に含まれるか確認する。
#    出力末尾に "CONTROL-FLOW INTEGRITY VIOLATION DETECTED" が出れば検出。
```

`monitor-rop` パッケージには **`monitor-cfg-test`** という self-test
バイナリも同梱されている。これは CFG だけ与えると合成 trace を作って
checker を走らせ、`RA HIJACK ... (rop_step)` を実証する。Phase 8 の
live snapshot pipeline 改良前でも CFG checker そのものの動作確認に
使える。

```sh
/tmp/mon/pkg/monitor-cfg-test \
    --cfg /tmp/rop/pkg/vuln-server.cfg.json \
    --binary /tmp/rop/pkg/vuln-server
# --- case "legal call/return"            -> TRACE VALID
# --- case "ROP chain ... rop_step"       -> *** CFI VIOLATION DETECTED ***
```

## 既知の限界 / 次の改善

> **検知ロジックは Phase 4 で heuristic から CFG ベース検証へ移行済**。
> SM 側に判定はなく、verifier (`monitor-verify --cfg --binary`) が
> vendor 提供の CFG と突き合わせて CFI 違反を flag する。詳細は
> [`docs/cfa-design.md`](../../docs/cfa-design.md) §3〜§6。

1. **live snapshot pipeline の制約**: SM ring は kHz オーダーで
   ローテーションし、daemon が動いた数秒後には daemon の trace は
   既に上書きされていることが多い。さらに enclave bootstrap (loader /
   runtime / eapp) が daemon と同じ低 VA に link されているため
   address-range filter だけでは混同する。現実装は `satp != self`
   + `depth >= 16` + `range hit > 50%` を組み合わせて絞り込んで
   いるが、確実性に欠ける。Phase 8 (`docs/cfa-design.md` §12) で
   `keystone-driver` の ioctl から daemon satp を取り出して
   passthrough する設計を予定。

2. **タイミング**: CTR は per-CPU で 256 entry / 約 25μs で一周。
   exploit と monitor-rop の起動間隔が長いと daemon の ROP 痕跡が
   他プロセスの分岐で上書きされる。`win()` の `pause()` でプロセス
   を生かしても、CTR は U-mode のみ記録なので CPU が daemon を
   スケジュールしない限りエントリは伸びない(本質的には 1. に帰着)。

3. **Linker relax 起因のアドレス変動**: `rop_step` / `win` のアドレス
   はビルドのたびに変わりうる。`exploit.py` の定数を毎回更新する必要
   がある(daemon の stderr で確認できるので運用上は許容)。CFA 化後は
   binary hash + CFG が attestation に同梱されるので、verifier 側で
   symbol→addr の解決を自動化できる。

4. **gadget 単独**: 現在のチェーンは `rop_step` と `win` だけ。
   実用的な ROP は register 操作 / syscall 呼び出しなどを含むが、
   CFG ベース検証は任意の gadget 構成で saved-RA hijack を捕まえる
   ので論証としては成立する(`monitor-cfg-test` で実証済)。

5. **検知ロジックの限界**: data-only attack や control-data only attack
   は CFA でも検出不可。signal handler / setjmp による合法な ra 変更も
   現実装はサポートしない。詳細は `docs/cfa-design.md` §7。
