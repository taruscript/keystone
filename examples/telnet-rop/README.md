# telnet-rop — Scrofa Note CTF + CTR-based ROP Attestation

Keystone エンクレーブ内に、意図的に stack overflow を含むノートサービス
`Scrofa Note` を置き、TCP 越しに入力したペイロードで return address を
上書きして ROP を起こすことを狙うサンプルです。

ROP の有無は Security Monitor (SM) が CTR (Control Transfer Records) を読み、
`rop_attest_data` として署名付きレポートに埋め込んで返します。

```text
[attacker / TCP client]
        | TCP:7777
        v
[telnet-runner (host)]
        | ocall
        v
[telnet-eapp (enclave)]
        | SBI: attest_enclave
        v
[Security Monitor (SM)]
  CTR read -> ROP analysis -> Ed25519 signature
```

## Current Status

現状の実装は「ビルドは通るが、攻撃デモはまだ未完」の段階です。

- `build-generic64` が既に存在するこの作業ツリーで、
  `make -j4 telnet-eapp-package` は成功した
- 生成物 `telnet-eapp`、`telnet-runner`、`telnet-rop.ke` を確認した
- `telnet-eapp` の実バイナリを `objdump` で確認し、
  `exploit.py` の `PADDING=280` と `WIN_ADDR=0x10254` は現物と一致した
- 実際に QEMU guest へ SSH で入り、
  `/root/telnet-rop-dev` に固定展開して `telnet-runner` を起動できた
- ホスト側で SSH local forward を張り、
  `pwntools.remote('127.0.0.1', 17777)` で banner 受信まで確認した
- ただし `exploit.py` は現状 `saved ra = attest_and_report` の ret2win までで、
  SM の ROP 判定しきい値を越えるだけの gadget chain はまだ組んでいない
- つまり「パッケージ生成までは確認済み、CTR で違反判定が出る exploit は未完成」

この README 更新時点では、QEMU 上の exploit 開発用導線までは確認済みです。
ただし `ROP_DETECTED_FLAG` が安定して立つ exploit 実測まではまだ完了していません。

## What The Code Actually Does

現在の実装は旧 README にあった `SAFE` / `ATTACK` コマンド型ではありません。
コードの実体は以下です。

- enclave 側: [eapp/main.c](./eapp/main.c)
- host 側: [host/main.cpp](./host/main.cpp)
- 攻撃スクリプト: [exploit.py](./exploit.py)
- 簡易クライアント: [attack.py](./attack.py)

enclave 側の流れ:

1. 起動直後に 1 回だけ banner を `OCALL_WRITE` で送る
2. `OCALL_GET_INPUT` でクライアント入力を全部まとめて受け取る
3. その後は ocall なしで `note_main()` を実行する
4. 先頭 1 byte の mode を解釈する
5. mode が `X` のときだけ `buf_gets(note)` で stack overflow が起きうる
6. `note_main()` が `return` した後、通常経路では `attest_and_report()` に進む

重要なのは、CTR をきれいに残すために `OCALL_GET_INPUT` が「最後の CTR clear」に
なるよう設計されている点です。以後の制御遷移は enclave 内に閉じるため、
ROP gadget chain が発生すれば SM から観測できます。

## Real Client Protocol

このサンプルは telnet 風ではありますが、対話型ではありません。
サーバは mode byte と optional payload をまとめて先に受け取ります。

実際のプロトコル:

1. TCP 接続する
2. 初回 banner を受け取る
3. `N` または `X` を先頭 1 byte として送る
4. `X` の場合は次行に payload を送る
5. `--\n` を送るか、write side を close して入力終端を示す
6. enclave が内部で one-shot 処理し、最後に attestation verdict を返す

mode の意味:

- `N`: normal path。payload なしで通常の attestation へ進む
- `X`: exploit path。次行が `buf_gets(note)` にそのまま入る

したがって `nc` や telnet で 1 行ずつ対話するより、
`exploit.py` のように一括送信するクライアントが前提です。

## Verified Build Path

この作業ツリーで確認したのは「既にビルド済みの Keystone ツリーに対する再ビルド」です。
クリーン環境からのフルビルドまでは再検証していません。

```bash
cd /path/to/keystone

BUILD_DIR=build-generic64/buildroot.build/build/keystone-examples-*
SDK_DIR=build-generic64/buildroot.build/per-package/keystone-examples/host/usr/share/keystone/sdk
TOOLCHAIN=build-generic64/buildroot.build/per-package/keystone-examples/host/share/buildroot/toolchainfile.cmake
RUNTIME=build-generic64/buildroot.build/build/keystone-runtime-*

cd $BUILD_DIR
cmake . \
  -DKEYSTONE_SDK_DIR=$SDK_DIR \
  -DKEYSTONE_BITS=64 \
  -DKEYSTONE_EYRIE_RUNTIME=$RUNTIME \
  -DCMAKE_TOOLCHAIN_FILE=$TOOLCHAIN

make -j4 telnet-eapp-package
```

再ビルド時には以下が生成されることを確認しました。

- `telnet-rop/telnet-eapp`
- `telnet-rop/telnet-runner`
- `telnet-rop/telnet-rop.ke`

`make -j4 telnet-eapp-package` の最終行:

```text
[100%] Built target telnet-eapp-package
```

## Offsets Confirmed From The Built Binary

`telnet-eapp` を `objdump` した結果、現状の exploit 定数は次の通りです。

```text
0000000000010254 <attest_and_report>:
00000000000102fc <note_main>:
   102fc: addi sp,sp,-288
   10318: sd   ra,280(sp)
```

つまり:

- `NOTE_SIZE = 0x100`
- `PADDING = 280`
- `WIN_ADDR = 0x10254`

これは `exploit.py` のハードコード値と一致しています。

## Why The Exploit Is Not Finished Yet

SM 側の判定条件は [sm/src/ctr_rop.c](../../sm/src/ctr_rop.c) で次の 2 つです。

```text
ret_count > call_count + 4
OR
gadget_count > 3
```

一方、現在の `exploit.py` がやっているのは「saved `ra` を
`attest_and_report()` に差し替えるだけ」の ret2win です。

`note_main()` の本体を `objdump` すると、CTR clear 後に目立つ call/return は
ほぼ `main -> note_main`、`note_main -> memset`、その後の attestation 呼び出ししかなく、
複数 gadget を踏むような chain はまだありません。

そのため静的に見る限り、

- `PADDING` と `WIN_ADDR` の解決まではできている
- だが ROP として検知されるほど return を積み増す実装にはなっていない

という状態です。

次の実装候補は以下です。

- `exploit.py` で複数 `ret` gadget を積んだ chain を構築する
- あるいは enclave 側に意図した ROP gadget を置き、安定して chain できるようにする
- その上で QEMU 上で `ROP_DETECTED_FLAG` が立つことを実測確認する

## Runtime Notes

実行時には以下が必要です。

- SM が CTR 有効でビルドされていること
- QEMU が CTR 対応 CPU option 付きで起動していること
- QEMU 内で `keystone-driver.ko` が読み込まれていること

CTR が無効な場合、host 側では `rop_attest_data` を解釈できず、
`data section too small — CTR not enabled?` のような表示になります。

## Verified Pwntools Dev Environment

通常の `.ke` 実行には注意が必要です。

```bash
./telnet-rop.ke
```

とそのまま実行すると、`makeself` により `/tmp/selfgz*` の一時ディレクトリに
展開され、その場で embedded script が走ります。

この挙動は「とりあえず 1 回動かす」には十分ですが、exploit 開発には不向きです。
理由は以下です。

- 実行ディレクトリが固定されない
- `telnet-runner` が `.ke` の親プロセスにぶら下がる
- ログや pidfile の置き場所を決めづらい
- `pwntools.ELF()` で見るローカル成果物と guest 側の実行配置を対応づけにくい

そのため、開発時は `.ke` をそのまま走らせず、guest 側の固定ディレクトリへ
`--target --noexec` で展開してから手動起動するのがよいです。

### 1. Guest へ package を置く

ホスト側:

```bash
SSH_KEY=build-generic64/overlay/root/.ssh/id-rsa

scp -P 9821 -i "$SSH_KEY" \
  build-generic64/buildroot.build/build/keystone-examples-*/telnet-rop/telnet-rop.ke \
  root@localhost:/root/telnet-rop.ke
```

### 2. Guest に固定ディレクトリへ展開する

guest 側:

```bash
mkdir -p /root/telnet-rop-dev
sh /root/telnet-rop.ke --target /root/telnet-rop-dev --noexec
```

展開後は `/root/telnet-rop-dev` に以下が見えるはずです。

- `telnet-eapp`
- `telnet-runner`
- `eyrie-rt`
- `loader.bin`
- `fw_jump.bin`

### 3. Keystone driver を読む

guest 側:

```bash
insmod /lib/modules/$(uname -r)/updates/keystone-driver.ko
ls -l /dev/keystone_enclave
```

`/dev/keystone_enclave` が出ればよいです。

### 4. Guest で runner を固定パスから起動する

guest 側:

```bash
cd /root/telnet-rop-dev
nohup ./telnet-runner telnet-eapp eyrie-rt loader.bin --port 7777 \
  >/root/telnet-rop-dev/telnet-runner.log 2>&1 </dev/null &
echo $! >/root/telnet-rop-dev/telnet-runner.pid
```

確認:

```bash
cat /root/telnet-rop-dev/telnet-runner.pid
sed -n '1,20p' /root/telnet-rop-dev/telnet-runner.log
```

期待ログ:

```text
[host] Listening on :7777
[host] Client protocol: send mode byte + payload, then '--\n' or shutdown SHUT_WR
```

### 5. ホストから SSH tunnel を張る

QEMU の通常起動では guest の `7777` はそのままホストへ露出していません。
したがって、`pwntools` は SSH local forward 越しに使うのが最も簡単です。

ホスト側:

```bash
SSH_KEY=build-generic64/overlay/root/.ssh/id-rsa

ssh -i "$SSH_KEY" \
  -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile=/dev/null \
  -o ExitOnForwardFailure=yes \
  -S /tmp/telnet-rop-tunnel.sock \
  -M -f -N \
  -L 17777:127.0.0.1:7777 \
  -p 9821 root@localhost
```

この README 更新時点では、`localhost:17777` で tunnel listener が立ち、
そこに対して `pwntools.remote()` で接続できることを確認しました。

### 6. pwntools から疎通確認する

ホスト側:

```bash
python3 - <<'PY'
from pwn import remote, context
context.log_level = 'error'
io = remote('127.0.0.1', 17777, timeout=10)
try:
    print(repr(io.recv(timeout=5)))
finally:
    io.close()
PY
```

確認できた出力:

```text
b'(\xef\xbd\xa5(oo)\xef\xbd\xa5) Scrofa Note CTF\nSavedata ID: SCROFANOTESERVIC\n'
```

つまり、以後はホスト上の `pwntools` から
`remote('127.0.0.1', 17777)` として exploit を組めます。

### 7. tunnel を閉じる

ホスト側:

```bash
SSH_KEY=build-generic64/overlay/root/.ssh/id-rsa

ssh -i "$SSH_KEY" \
  -S /tmp/telnet-rop-tunnel.sock \
  -p 9821 root@localhost \
  -O exit
```

### 8. 補足

- guest 側には `pkill` が入っていないことがある
- そのため runner の停止は pidfile か `ps -ef | grep telnet-runner` で行うのが安全
- `pwntools` は update check のメッセージを出すことがある
- 必要なら `~/.config/pwn.conf` または `~/.pwn.conf` で update check を止める

## Running The Current Exploit Scaffold

環境構築後、ホスト側からは次のように叩けます。

```bash
python3 exploit.py 127.0.0.1 17777
```

現行の `exploit.py` は `pwntools` ベースです。

- `ELF()` でローカルの `telnet-eapp` から `attest_and_report` symbol を引く
- `remote()` で SSH tunnel 越しに guest の service へ接続する
- `flat()` で ROP payload を組む
- `--binary` `--gadget` `--hops` `--log-level` を調整できる

調査時は例えば次のように使えます。

```bash
python3 exploit.py 127.0.0.1 17777 --log-level debug
python3 exploit.py 127.0.0.1 17777 --hops 8
python3 exploit.py 127.0.0.1 17777 --gadget 0x1074c
```

ただし前述の通り、この `exploit.py` は現状「ROP 検知まで確定した攻撃」ではなく、
ret2win 足場コードです。

## Legacy Note About attack.py

`attack.py` は現在の fixed protocol に合わせた簡易クライアントです。
ただし実際の exploit 調整は `exploit.py` を使ってください。

## Related Files

- ROP report schema: [sdk/include/shared/rop_policy.h](../../sdk/include/shared/rop_policy.h)
- SM analysis logic: [sm/src/ctr_rop.c](../../sm/src/ctr_rop.c)
- Third-party verifier reference: [examples/rop-attestation/verifier/verify.cpp](../rop-attestation/verifier/verify.cpp)
