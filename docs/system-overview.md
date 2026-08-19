# System Overview — CTR-driven CFA on Keystone

> **Security status (2026-07-06):** このoverviewのdata flowは実装説明として
> 有効だが、malicious kernelに対するend-to-end保証は未成立である。監査済みの
> trap経路、反例、部分修正、残存制約は
> [`cfa-security-audit.md`](./cfa-security-audit.md)を参照。

このドキュメントは Phase 1〜9 で構築された現状の実装を「今これがどう
動いているか」という視点でまとめた **READ-THIS-FIRST** 用。歴史的経緯
や設計議論は触れず、現コードベースの構造・データフロー・確認手順に
絞っている。背景や設計の原典は本 doc 末尾の §関連ドキュメント を参照。

## 1. このシステムは何をするか

RISC-V Keystone enclave 上で、**untrusted Linux 側で動く daemon の
ROP 攻撃を Hardware CTR (Ssctr) と Enclave attestation の組み合わせで
リモート検知する** 仕組みを構築している。Ssctr 拡張そのものに馴染みが
ない場合は先に [`ssctr-primer.md`](./ssctr-primer.md) を読むと、
以下の段の CSR 名や WRPTR 等の用語が腹落ちする。コンポーネントとデータフロー:

1. Security Monitor (M-mode) が HW CTR を専有(`mstateen0[CTR]=0`)
   し、kernel-rooted attacker でも CTR 監視を無効化できないようにする
2. SM が per-trap で CTR snapshot を ring + per-satp preserve table に
   保管
3. monitor enclave (eapp) が daemon の satp/binary hash を host から
   受け取り、SM から該当 daemon の signed snapshot を引き出す
4. host 側 verifier が **vendor 静的解析で得た CFG** と signed trace を
   突き合わせ、観測された branch が CFG の合法 edge に乗っているかを
   shadow stack で検証する
5. saved RA を踏み倒した return(= ROP の本質的特徴)が **`RA HIJACK`
   violation** として具体アドレス付きで検出される

### 何がどこまで実証されているか — 先に明記

このシステムは「コンポーネント単位で機能を実証」と「live end-to-end
で gadget chain を flag」を **同列に語ってはいけない**:

- **コンポーネント単位(実証済)**:
  - Phase 6 の self-test `monitor-cfg-test` が、`vuln-server.cfg.json`
    の実アドレスから合成した trace を CFG checker に直接食わせ、
    正常 trace → `TRACE VALID`, gadget chain hijack →
    `RA HIJACK ... (rop_step)` の具体的 violation を出すことを実証
  - SM 側 CTR 専有・signed report 発行・satp filter・per-satp preserve
    の各段は live end-to-end で動作確認済(§5 step 3 で signed report が
    daemon の satp/binary hash と一致することを確認できる)
- **live end-to-end gadget chain 検出(部分達成・確率依存)**:
  - §5 step 3 の live demo の典型出力は `RESULT: TRACE VALID`。これは
    captured frame が **post-attack busy-loop の合法 path** であるため
    で、検出ロジックの失敗ではなく「攻撃時 CTR 状態を live で取り
    そびれた」結果
  - 攻撃時 frame そのものが SM ring に届くタイミングで monitor-rop が
    起動できれば flag するが、現 preserve policy(deepest-first wins,
    1 slot)では post-attack 同 depth frame が locking-in されがち
  - 詳細は §7「既知の限界」と
    [`cfa-design.md §13.4`](./cfa-design.md) を参照

つまり「CFG checker が ROP を捕まえる」と「live で必ず捕まる」は別問題で、
**前者は実証済、後者は確率依存**。論証としては前者で十分(検出ロジック
の正しさは合成 trace で示せれば足りる)が、デモの見栄えとして後者まで
詰めるかは Phase 10 candidate の論点。

## 2. アーキテクチャ俯瞰

```
┌─────────────────────────── Untrusted Linux ───────────────────────────┐
│                                                                       │
│  vuln-server (PID 223)               monitor-rop.ke (host runner)     │
│  ├─ rop_step gadget                  ├─ daemon ELF を hash (SHA3-256) │
│  ├─ handle()  [overflow]             ├─ daemon PID → ioctl resolve →  │
│  └─ win() busy loop                  │     satp                       │
│                                      └─ binary_info を eapp に OCALL  │
│              attack ↓                                                 │
└──────────────────────────────────────────────────────────────────────┘
                       │ ECALL (Linux S-mode)
            ┌──────────▼──────────┐
            │ keystone-driver     │ KEYSTONE_IOC_GET_PROC_SATP(pid)
            └──────────┬──────────┘
                       │ ECALL (M-mode)
┌──────────────────────▼─────────────── Security Monitor (M-mode) ──────┐
│  per-trap hook → ctr_snapshot_take()                                  │
│    • read CTR via SISELECT/SIREG                                      │
│    • write SCTRSTATUS = 0  (reset HW write pointer)                   │
│    • if !cpu_is_enclave_context() → preserve_nonencl(slot)           │
│      (Phase 9: per-satp deepest, strict-> overwrite)                 │
│                                                                       │
│      s_ring[256]                       s_nonencl[1] (per-satp)        │
│      (CTR の history)                  (deepest frame ロック)         │
│           │                                 │                         │
│           └────────────┬────────────────────┘                         │
│                        │ get_ctr_snapshot_by_range(target_satp,…)     │
└────────────────────────┼─────────────────────────────────────────────┘
                         │
              ┌──────────▼──────────┐
              │ monitor eapp        │
              │  • OCALL_GET_BINARY_INFO で hash + text_base + satp 受領│
              │  • snapshot に WRPTR 保存                              │
              │  • verdict = MONITOR_VERDICT_UNKNOWN                   │
              │  • attest_enclave → Ed25519 chain sign                 │
              └──────────┬──────────┘
                         │ signed report.json
              ┌──────────▼──────────┐
              │ host verifier       │
              │  monitor-verify     │
              │  --cfg --binary     │
              │   1. binary SHA3 一致確認                               │
              │   2. WRPTR で entries[] を時系列ソート                  │
              │   3. shadow stack で CFG check                          │
              └─────────────────────┘
                         │
            TRACE VALID  /  *** CFI VIOLATION DETECTED *** (RA HIJACK)
```

## 3. 主要コンポーネント — どこに何があるか

### Security Monitor (M-mode)

| ファイル | 役割 |
|---------|------|
| `sm/src/thread.c` | `keystone_ctr_init()`: `mstateen0[CTR]=0`, `sctrctl=U_ENABLE`, `sctrdepth=256` 設定 |
| `sm/src/ctr_snapshot.c` | snapshot ring(256 slots), per-satp preserve buffer(1 slot, deepest-wins), per-trap hook |
| `sm/src/ctr_rop.h` | CTR/CSR 定数(SCTRDEPTH_MASK, SCTRSTATUS_WRPTR_MASK 等) |
| `sm/src/enclave.c` | `get_ctr_snapshots()`, `get_ctr_snapshot_by_range(target_satp, …)` |
| `sm/src/sm-sbi*.c` | SBI dispatcher: 3007/3008/3009 を Keystone 拡張 |

OpenSBI patch:
- `overlays/keystone/patches/opensbi/opensbi-keystone-ctr-mtimer-hook.patch` —
  trap entry に `keystone_ctr_on_trap` 関数ポインタフックを追加

### Linux kernel driver

| ファイル | 役割 |
|---------|------|
| `linux-keystone-driver/keystone-ioctl.c` | `keystone_get_proc_satp()`: pid → mm->pgd → satp |
| `sdk/include/shared/keystone_user.h` | `KEYSTONE_IOC_GET_PROC_SATP` 定義 |

### Runtime (Eyrie, S-mode in enclave)

| ファイル | 役割 |
|---------|------|
| `runtime/call/sbi.c` | `sbi_get_ctr_snapshot_by_range(target_satp, ...)` |
| `runtime/call/syscall.c` | runtime syscall 1005/1007 を SBI に転送 |

### SDK (eapp 側)

| ファイル | 役割 |
|---------|------|
| `sdk/include/shared/rop_policy.h` | `struct ctr_snapshot`, `struct monitor_report`, `struct binary_info` |
| `sdk/include/app/syscall.h` | eapp 用 helper: `get_ctr_snapshot_by_range(...)` |
| `sdk/tools/cfg_extract/cfg_extract.py` | ELF → CFG JSON 抽出ツール |

### Host runner / monitor enclave / verifier

| ファイル | 役割 |
|---------|------|
| `examples/monitor-rop/eapp/main.c` | OCALL で binary_info を受領、SBI で snapshot 取得、attest |
| `examples/monitor-rop/host/runner.cpp` | `--daemon-pid` を ioctl で satp 解決し OCALL で eapp に渡す |
| `examples/monitor-rop/host/monitor_host.cpp` | OCALL handler (`OCALL_GET_BINARY_INFO` 含む) |
| `examples/monitor-rop/verifier/cfg_check.{cpp,hpp}` | **CFG ローダ + shadow stack walker** |
| `examples/monitor-rop/verifier/verify.cpp` | 第三者検証 CLI(`--cfg --binary`) |
| `examples/monitor-rop/verifier/cfg_self_test.cpp` | `monitor-cfg-test`: 合成 trace で checker を直接駆動 |

### untrusted-rop demo target

| ファイル | 役割 |
|---------|------|
| `examples/untrusted-rop/vuln/server.c` | TCP 17777 で待受け、`handle()` の stack overflow |
| `examples/untrusted-rop/exploit.py` | rop_step × 24 → win() の chain 送信 |
| `examples/untrusted-rop/run-from-host.sh` | host 側 orchestration(全自動) |
| `examples/untrusted-rop/CMakeLists.txt` | POST_BUILD で cfg_extract.py を走らせ `vuln-server.cfg.json` を package に同梱 |

## 4. データフロー(時系列)

### attestation 発行までの 1 サイクル

```
0. boot:  SM init → mstateen0 ロックダウン → trap-entry hook 登録
          以後、全 M-mode trap が ctr_snapshot_take を起動

1. 攻撃: TCP exploit が daemon の handle() を overflow → rop_step × 24
   → win() に到達。daemon は busy loop に入り satp を持続 produce

2. daemon 動作中の per-trap snapshot:
       cpu_is_enclave_context() == false
   → preserve_nonencl_snapshot(slot) が走る
   → s_nonencl[0] に「最深(最初の depth=256)snapshot」を locking-in

3. orchestration script:
   - daemon PID を ps から抽出
   - daemon binary を SCP で host へ持ってきて hash + text 範囲取得
   - monitor-runner に --daemon-binary --text-base --text-size --daemon-pid 渡す

4. monitor-runner:
   - /dev/keystone_enclave に ioctl KEYSTONE_IOC_GET_PROC_SATP(pid) 発行
   - 返ってきた satp を struct binary_info の target_satp に詰める
   - enclave 起動

5. eapp:
   - ocall(OCALL_GET_NONCE)        → verifier nonce 受領
   - ocall(OCALL_GET_BINARY_INFO)  → binary_info 構造体受領
   - get_ctr_snapshot_by_range(text_base, text_base+size, target_satp)
       → SM が s_nonencl[0] をチェック、satp 一致 + range hit を確認 → snap 返却
   - report に hash, WRPTR, snapshot を詰める。verdict = UNKNOWN
   - attest_enclave → SM が Ed25519 で nonce + 全 report を署名

6. host runner:
   - 署名済み report.json を OCALL_COPY_REPORT で受領、ファイル出力

7. verifier (host or guest 上):
   - report.json + dev_pubkey で signature chain 確認
   - SHA3-256(binary) と report.expected_binary_hash を一致確認
   - WRPTR で entries[] を時系列ソート
   - shadow stack を空で初期化、entries を walk
       DIRECT_CALL → shadow.push(branch.ret_addr)
       INDIRECT_CALL → 同上 + e.to ∈ possible_targets check
       RETURN → expected = shadow.pop(); if expected != e.to → RA HIJACK violation
       BRANCH → e.to ∈ branch.targets check
       JUMP   → e.to == branch.target check
   - violations.empty() なら TRACE VALID, else CFI VIOLATION
```

## 5. ビルド + 動作確認手順

### 0. 環境
- 作業 dir: `/home/taru/workspace/snafkin/keystone`
- platform: QEMU RISC-V 64bit (`KEYSTONE_PLATFORM=generic` default)
- guest login: `root` / `sifive`(SSH `localhost:9821`、daemon `localhost:17777`)
- `unset LD_LIBRARY_PATH` を最初に実行(Buildroot は trailing : を弾く)

### 1. ビルド
通常:
```sh
make -j$(nproc)
```

SM / SDK ヘッダ / driver を触ったとき:
```sh
rm -rf build-generic64/buildroot.build/per-package/{host-keystone-sdk,keystone-sm,keystone-runtime,keystone-examples,keystone-driver,opensbi}
rm -rf build-generic64/buildroot.build/build/{host-keystone-sdk,keystone-sm,keystone-runtime,keystone-examples,keystone-driver,opensbi}-*
make -j$(nproc)
```

### 2. QEMU 起動
```sh
nohup make run-log > /tmp/qemu-stdout.log 2>&1 < /dev/null &
disown
until grep -q "buildroot login:" /tmp/qemu.log; do sleep 5; done; echo READY
```

### 3. live pipeline 動作確認 (Phase 1〜9 全経路)
```sh
bash examples/untrusted-rop/run-from-host.sh
```
**期待される出力(末尾)**:
```
[host]   daemon pid=NNN
[host] daemon binary hashed (SHA3-256) text=[0x10210, +0x5af78) satp=0x... (pid=NNN)
=== Monitor Report (version 1) ===
Snapshot satp  : 0x...?...?...83265   ← daemon の PPN と一致
CTR depth      : 256                  ← preserve buffer の deepest frame
WRPTR (HW)     : NN
=== CFA Verification ===
Trace entries checked         : 30
Trace entries skipped         : 0
Violations                    : 0
RESULT: TRACE VALID
```
**この出力の読み方**: 各段が動いていることの確認 — pid → satp 解決,
SM 側で daemon-tagged snapshot が preserve され, signature chain が
verifier に届き, CFG 検証が走った。ただし captured frame は典型的に
**post-attack busy-loop の合法 path**(rop_step gadget が実行された
瞬間の CTR 状態は §7 の preserve policy で locking-in されないため)
なので、`TRACE VALID` は **「pipeline 健全」の意であり「ROP が無かった」
の意ではない**。 gadget chain の検出ロジックそのものは次の step 4
self-test で確認する。

### 4. CFG checker 単体テスト(Phase 6 self-test)
guest 内で:
```sh
ssh -p 9821 root@localhost
modprobe keystone-driver
mkdir -p /tmp/rop /tmp/mon
/usr/share/keystone/examples/untrusted-rop.ke --target /tmp/rop/pkg --noexec
/usr/share/keystone/examples/monitor-rop.ke --target /tmp/mon/pkg --noexec
/tmp/mon/pkg/monitor-cfg-test \
  --cfg /tmp/rop/pkg/vuln-server.cfg.json \
  --binary /tmp/rop/pkg/vuln-server
```
**期待される出力**:
```
case "legal call/return" (2 entries) → 0 violations  → TRACE VALID
case "ROP chain ... rop_step" (6 entries) → 1 violation:
  RA HIJACK: shadow stack expected 0x108f4, observed return to 0x10688 (rop_step)
  → *** CFI VIOLATION DETECTED ***
```
**意味**: CFG checker の検出ロジックが saved-RA hijack を捕捉できる
ことを `vuln-server.cfg.json` の実アドレスに対して合成 trace で実証。

### 5. tamper drift デモ(Step C, optional)
```sh
make KEYSTONE_DEBUG_TAMPER_SIM=1 -j$(nproc)
# QEMU 再起動 → demo 実行 → verdict 表示で
#   RESULT: TAMPER ALERT — CTR config drift detected at sample time
# が出れば OK
```

### 6. CFG 抽出ツール単体確認
```sh
python3 sdk/tools/cfg_extract/cfg_extract.py \
  build-generic64/buildroot.build/build/keystone-examples-*/untrusted-rop/vuln-server \
  /tmp/cfg.json --pretty
# 期待: "wrote 20524 branches, 593 functions, 55 indirect-target candidates"

# rop_step (0x10688) と win (0x10698) には合法 caller がゼロであることを確認:
python3 -c '
import json
cfg = json.load(open("/tmp/cfg.json"))
for tgt in ("0x10688", "0x10698"):
    callers = [pc for pc, br in cfg["branches"].items()
               if "target" in br and br["target"] == tgt]
    print(f"{tgt} callers: {callers or \"(none — ROP detection ground truth)\"}")
'
```

### 7. 後片付け
```sh
ssh -p 9821 root@localhost poweroff
# or
pkill -9 -f qemu-system-riscv
```

## 6. 重要な定数 / 構造体

### CTR snapshot 構造体(`sdk/include/shared/rop_policy.h`)
```c
struct ctr_snapshot {
    uint64_t mtime;           // sample 時刻
    uint64_t satp;            // sample 時の S-mode satp
    uint32_t depth;           // valid entries[] 数
    uint32_t alert_flags;     // CTR_ALERT_* (tamper drift)
    uint32_t wrptr;           // sctrstatus.WRPTR (時系列復元用)
    uint32_t reserved;
    struct rop_ctr_entry entries[256];
};
```

### binary_info(host → eapp 受け渡し)
```c
struct binary_info {
    uint8_t  sha3_256[32];    // daemon ELF hash
    uint64_t text_base;       // .text 開始 VA
    uint64_t text_size;       // .text サイズ
    uint64_t target_satp;     // 0=heuristic mode, ≠0=satp pin mode
};
```

### SBI / OCALL ID
| ID | 名前 | 場所 |
|----|------|------|
| 3007 | `SBI_SM_GET_CTR_SNAPSHOTS` | ring 走査 |
| 3008 | `SBI_SM_TAMPER_SIM` | debug only |
| 3009 | `SBI_SM_GET_CTR_SNAPSHOT_BY_RANGE` | satp/range filter(Phase 8+) |
| 1007 | `RUNTIME_SYSCALL_GET_CTR_SNAPSHOT_BY_RANGE` | runtime → SBI 中継 |
| 1 | `OCALL_COPY_REPORT` | eapp → host: signed report |
| 2 | `OCALL_GET_NONCE` | host → eapp: nonce |
| 3 | `OCALL_GET_BINARY_INFO` | host → eapp: hash + text + satp |
| `_IOWR(0xa4, 0x10, ...)` | `KEYSTONE_IOC_GET_PROC_SATP` | driver: pid → satp |

## 7. 既知の限界

### 構造的限界(設計上の選択)
- **data-only attack / control-data only attack** は CFG ベースでは
  原理的に検出不可
- **共有ライブラリ呼び出し**: vendor CFG は static binary 限定
- **signal handler / setjmp による合法 RA 改変**: デモ daemon 未使用
  のため一般化は future work
- **indirect call の forward edge enumeration**: 現状 `.rodata/.data`
  を全関数アドレス候補としてプール化する粗い実装。型情報を使った絞り
  込みは libelf C++ 化と合わせて将来課題

### 運用上の留意
- **ptrace_may_access が GPL export されておらず**、driver は
  `CAP_SYS_PTRACE` で代替(demo は root 実行で問題なし、production は
  kernel patch 推奨)
- **deepest-first wins, 1 slot policy** — §1 で言及した live end-to-end
  の確率依存性の直接の原因。設計選択の根拠と trade-off を記録しておく:

  - **なぜ 1 slot か**: ring (256 slots × 6 KiB = 1.5 MiB) と
    Linux kernel image (0x80200000) の間に挟まれた SM region
    に置く必要があり、`.bss` を太らせると linker が
    `sanctum_*` keys 領域(0x801ff000 固定)を踏み越える。Phase 9
    bring-up 中、4 slot 版で boot に失敗し 1 slot に縮めた経緯
    あり(`cfa-design.md §13.2`)。実機(より大きな SM 領域を
    持つ platform)では N slot 化は安全に拡張可能。
  - **なぜ deepest-first wins(strict `>`)か**: 同 depth の更新を
    許す(`>=`)と、daemon が depth=256 で busy-loop している間
    per-trap で 6 KiB sbi_memcpy が走り、kHz 帯の trap 上で
    kernel boot が starve(OpenSBI banner にも到達しない symptom
    を Phase 9 bring-up で実測済)。strict `>` は memcpy を実質
    一回限りにする生存戦略でもある。
  - **N slot 化したときの選択肢**: (a) FIFO 的に古い frame を捨てる
    → 最初に lock-in した frame を上書きできるので live で
    gadget chain を捕まえやすくなるが、tamper drift など
    "古いが価値がある" frame を失う; (b) 最も深い N 個を保持
    → 同 depth が大量に流れる現状 daemon では結局 strict `>` 相当
    の挙動になる; (c) **content-aware**(RET/CALL バランス重視で
    保存)— 旧 ROP_LIKELY heuristic の SM 内部復活に近い。本研究
    の「SM は raw 観測者・判定は verifier」という Phase 4 の方針
    と相性が悪い。論文用実験データ取得時に再考(`cfa-design.md §13.4`)。
- **論証**: gadget chain 検出の論理的根拠は Phase 6 self-test
  (`monitor-cfg-test`)で `RA HIJACK ... (rop_step)` 出力が確認済

## 8. 関連ドキュメント

- **Ssctr の前提知識**: [`ssctr-primer.md`](./ssctr-primer.md)
  (CSR 群、entry の読み方、WRPTR、分岐 type 16 種、Smstateen 連携、
  **「per-hart で per-process ではない」というスコープ問題と本研究の
  per-trap snapshot + satp tagging による解決法 §6**)
- 設計の歴史と詳細: [`cfa-design.md`](./cfa-design.md)
- Phase 1〜3 + C + D の前史: [`untrusted-rop-design.md`](./untrusted-rop-design.md)
- demo 単体の使い方: [`../examples/untrusted-rop/README.md`](../examples/untrusted-rop/README.md)
- ビルド/起動の運用: [`./README.md`](./README.md)

## 9. コミットマッピング(Phase ごと)

| Phase | コミット |
|-------|----------|
| 1〜3 + C + D | `0667abc`, `00197bb` 等(初期実装、`d0b1f62a` 以前) |
| 4 | `3d40576` (SM 簡素化), `7bd1b08` (eapp/verifier) |
| 5 | `d2a59ec` (cfg_extract.py) |
| 6 | `3018b5d` (CFG checker + monitor-cfg-test) |
| 7 | `7267b0f` (SBI), `f1db5aa` (orchestration), `b56db01` (docs) |
| 8 | `551ae79` (SM/driver), `c9274db` (eapp/host), `6378f65` (docs) |
| 9 | `dc713d8` (per-satp preserve), `1c11697` (docs) |
