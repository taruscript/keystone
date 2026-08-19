# CTR-driven Control-Flow Attestation 設計書

> **Security status (2026-07-06):** 本文中の完了・`TRACE VALID`という記述は、
> 悪意あるS-mode OSに対する完全なper-process CFAを意味しない。satp帰属、
> frame境界、capture continuity、watch/freeze権限をコード監査した結果と
> 実際に保証できる範囲は[`cfa-security-audit.md`](./cfa-security-audit.md)を
> 優先すること。

`untrusted-rop-design.md` の続編。Phase 1〜3 + C + D で構築した
「SM が CTR を専有 → snapshot ring → enclave が署名」基盤の上に、
**ベンダー側が知る正規 CFG と verifier 側で照合する**形で ROP 検知を
rigorous 化する計画。Phase 4〜7 として実装する(完了済)+ Phase 8 で
snapshot capture pipeline を補強する。

---

## 実装ステータス(2026-04-30 時点)

| Phase | 内容 | 状態 |
|-------|------|------|
| **4** | SM 簡素化 + WRPTR + binary hash | ✓ 完了(コミット `3d40576`, `7bd1b08`) |
| **5** | CFG 抽出ツール(`sdk/tools/cfg_extract/cfg_extract.py`) | ✓ 完了(コミット `d2a59ec`) |
| **6** | Verifier の CFG checker + self-test | ✓ 完了(コミット `3018b5d`)。`monitor-cfg-test` で hand-crafted trace に対し `RA HIJACK ... (rop_step)` を検出することを実証 |
| **7** | 配線統合(SBI / OCALL / CMake / orchestration) | ✓ 配線済(コミット `7267b0f`, `f1db5aa`, `b56db01`) |
| **8** | satp passthrough(`KEYSTONE_IOC_GET_PROC_SATP` + SBI satp 引数) | ✓ 配線済。daemon PID → satp の解決と eapp への passthrough まで動作確認済 |
| **9** | Snapshot eviction の解消(SM 側で daemon 由来 snapshot を auto preserve) | ✓ 実装済(コミット `dc713d8`)。per-satp 1 slot の preserve buffer + strict-greater depth policy。end-to-end で daemon snapshot が verifier まで届く |

Phase 6 までで CFG 検証ロジックの正しさは self-test で証明済。Phase 7
で配線が完成し、Phase 8 で `pid -> satp` 解決と SM 側 satp filter が
入った。Phase 9 で per-satp の deepest-frame preserve buffer を追加し
ring rotation race を構造的に解消。end-to-end で **daemon の signed
snapshot が verifier まで確実に届く**状態に到達した(`TRACE VALID`
出力例で確認済)。残課題は **「攻撃時の CTR 状態(gadget chain)を
特定的に捕捉する policy」** で、現在の "deepest-first wins" は post-
attack busy loop の depth=256 frame を locking-in するため、攻撃直後
の同じく depth=256 frame は overwrite されない。これは demo の見栄え
に関わるが論証は self-test で済んでいるため留保。

---

## 0. 出発点と問題意識

現状(Phase 1〜3 + C + D 完了時点):

- SM が CTR を HW 強制で専有(Phase 1) — **構造的に堅牢**
- snapshot ring + per-trap hook で連続サンプリング(Phase 2 + 改良)
- Ed25519 署名による遠隔検証可能 attestation(Phase 3)
- 検出 logic は **heuristic**(`near_run >= 5` 連続 RETURN)
  - 我々の `rop_step` gadget(同一 from-PC からの ret 連発)を捕まえる
    調整値で動いているが、demo-tuned で robust とは言えない
  - 通常 Linux 動作で false positive を起こす可能性
  - 多様な gadget(forwarding gadgets、stack pivot 等)を使う実 ROP は
    検出を逃げ得る

研究論証としての弱点:
**「ベンダー(プログラム製作者)は正規実行の CFG を完全に知っている」
という最強の事前知識を活用できていない。**

正規 CFG は ROP 攻撃の定義により絶対に違反される(saved ra を上書きして
作る gadget chain は、ソースコードのどの呼出経路にも対応しない)ので、
これと突き合わせれば理論的に検出漏れがゼロになる。

---

## 1. 目的

1. SM 側の判定 heuristic を撤去し、SM は **「raw trace + binary
   measurement」を真正に観測・署名する**役に純化する
2. Verifier に **CFG 解析 + path 検証**を実装し、観測 trace が
   合法 path 集合に含まれるかを判定する
3. 検出結果を **「entry N で ret 0x10688 → 0x10688: 該当 callsite なし」**
   のように具体的な逸脱箇所まで報告する形に格上げする

---

## 2. アーキテクチャの差分

### 2.1 SM 側の役割再定義

| 項目 | Phase 1〜3+D 時点 | Phase 4 以降 |
|------|-------------------|--------------|
| `CTR_ALERT_ROP_LIKELY` heuristic | SM 側で判定(near_run >= 5) | 削除(または informational hint に降格) |
| Snapshot 内容 | branch entries + alert flags | branch entries + **WRPTR**(時系列復元用) |
| Verdict 計算 | SM/eapp が `MONITOR_VERDICT_ROP` を出す | SM は出さない、eapp も出さない |
| 署名対象 | 監視結果 + verdict | **raw trace + binary measurement** |
| satp ↔ binary 紐付け | なし | `binary_hash[32]` を attestation に同梱 |
| Tamper drift alert(C デモ) | あり | あり(維持) |

### 2.2 Verifier 側の役割追加

| 項目 | 現状 | Phase 4 以降 |
|------|------|--------------|
| 署名検証 | Ed25519 chain check | 同左 |
| 内容解釈 | レポート表示のみ | **CFG 解析 + path 検証** |
| 入力 | `report.json` | `report.json` + ELF binary + CFG description |
| 出力 | "Verdict: ROP/normal" の表示 | **「entry N で CFG 違反: 具体的逸脱内容」** |

### 2.3 CFG 知識の所在

```
┌─────────────────────┐
│ Vendor / Developer  │
│   - daemon source   │
│   - daemon ELF      │
│   - cfg_extract → CFG JSON
└──────────┬──────────┘
           │ ship together
           ▼
   ┌──────────────┐
   │   Verifier   │ ← signed report (raw trace) ── from device
   │   - CFG JSON │
   │   - daemon binary hash
   │   - check trace ⊂ legal paths
   └──────────────┘
```

CFG はベンダーが事前に静的解析で抽出する。Verifier はそれを基準に
「観測されたあらゆる branch が CFG 内の合法 edge か」を確認する。

---

## 3. Phase 4: SM の簡素化 + binary identity 付与

### 3.1 Snapshot 構造拡張

`struct ctr_snapshot`:

```c
struct ctr_snapshot {
  uint64_t mtime;
  uint64_t satp;
  uint32_t depth;
  uint32_t alert_flags;     /* tamper drift bits のみ残す */
  uint32_t wrptr;           /* NEW: HW write pointer at sample time */
  uint32_t reserved;
  struct rop_ctr_entry entries[CTR_SNAPSHOT_MAX_ENTRIES];
};
```

`ctr_snapshot_take()` で `csr_read(CSR_SCTRSTATUS)` から WRPTR を取得し、
保存。これにより verifier は `entries[]` を時系列順に並べ替え可能になる
(CTR は ring buffer なので index 順 ≠ 時間順)。

### 3.2 Monitor report 拡張

`struct monitor_report`:

```c
struct monitor_report {
  /* 既存フィールド */
  ...
  /* NEW: 観測対象プロセスの binary measurement.
   * eapp は host から OCALL で受け取り、ここに格納する。
   * Verifier はこれを CFG JSON 内の binary_hash と突き合わせる。 */
  uint8_t expected_binary_hash[32];
  /* NEW: WRPTR for time reordering of `entries[]` */
  uint32_t snapshot_wrptr;
};
```

### 3.3 Heuristic 撤去

- `sm/src/ctr_snapshot.c`: `near_run` 閾値検査を削除。`CTR_ALERT_ROP_LIKELY`
  のセットを消す。tamper drift 系(MSTATEEN_DRIFT, SCTRCTL_DRIFT,
  SCTRDEPTH_DRIFT)は維持。
- `sm/src/ctr_snapshot.c`: 診断 `sbi_printf("[SM] ROP_LIKELY:...")` を撤去。
- `sm/src/sm-sbi-opensbi.c`: dispatcher の per-SBI `sbi_printf` も撤去
  (production cleanup)。
- `examples/monitor-rop/eapp/main.c`: `analyze()` は ret/call/gadget の
  raw count だけ計算。verdict は `MONITOR_VERDICT_UNKNOWN` で固定。
  (verifier 側で判定するため)
- `MONITOR_VERDICT_UNKNOWN = 2` を `shared/rop_policy.h` に追加。

### 3.4 Preserved evidence buffer の意味再定義

現状: alert が立った snapshot を ring rotation から守るために独立コピー。

Phase 4 以降: **alert は tamper drift 由来のみ**になる(ROP_LIKELY が消えるため)。
それでも C デモ用に preserve buffer は残す。

### 3.5 完了条件

- monitor-rop の signed report に `wrptr` と `expected_binary_hash` が含まれる
- SM 側に判定ロジックが残っていない(grep で確認)
- C デモ(tamper_sim → SCTRCTL_DRIFT 検出)は引き続き動作
- D デモ(現状の verdict=ROP)は **一旦 "verifier に委ねるため判定保留"** な
  状態になる(次の Phase で復活)

### 3.6 規模

0.5〜1 日。

---

## 4. Phase 5: CFG 抽出ツール

### 4.1 新規ツール

`keystone/sdk/tools/cfg_extract/`(新規ディレクトリ)。

**初版実装**: Python スクリプト + `objdump` 出力パース。
本格化(C++ + libelf)は future work。

### 4.2 入出力

入力: ELF binary(daemon)
出力: JSON 形式の CFG description

```json
{
  "binary_path": "vuln-server",
  "binary_hash_sha256": "3a2f1e...",
  "text_base": "0x10000",
  "text_size": "0x1234",
  "branches": {
    "0x10688": { "kind": "ret",   "function": "rop_step", "size": 4 },
    "0x10120": { "kind": "call",
                  "target": "0x10560",
                  "ret_addr": "0x10124",
                  "size": 4 },
    "0x10100": { "kind": "branch",
                  "targets": ["0x10120", "0x10110"],
                  "size": 4 },
    "0x10300": { "kind": "indirect_call",
                  "possible_targets": ["0x10560", "0x10688"],
                  "ret_addr": "0x10304",
                  "size": 4 }
  },
  "functions": {
    "main":     { "start": "0x10770", "end": "0x10918" },
    "handle":   { "start": "0x106c4", "end": "0x10770" },
    "rop_step": { "start": "0x10688", "end": "0x10698" }
  }
}
```

### 4.3 RISC-V 分岐命令の分類

CFG 抽出時に各分岐を以下に分類:

| 命令 | rd | rs1 | 分類 |
|------|----|----|------|
| `JAL rd, imm` | rd != 0 | — | direct call(返り先 = pc + 4) |
| `JAL x0, imm` | rd == 0 | — | direct jump |
| `JALR rd, rs1, imm` | rd != 0 | — | indirect call |
| `JALR x0, ra, 0` | rd == 0 | rs1 = ra | ret(`c.jr ra` も同じ) |
| `JALR x0, rs1, imm` | rd == 0 | rs1 != ra | indirect jump |
| `BEQ/BNE/BLT/...` | — | — | conditional branch(taken target = pc+imm, fallthrough = pc+size) |
| `C.J imm` | — | — | direct jump(compressed) |
| `C.JR rs1` | — | — | indirect jump or ret |
| `C.JALR rs1` | — | — | indirect call(compressed) |

### 4.4 Indirect target enumeration(forward-edge CFI 風)

関数アドレスが `.rodata` / `.data` / `.text` 内に現れる場所を全列挙し、
indirect call の possible_targets とする。

**デモ用 daemon は indirect call を含まない**(static binary、関数ポインタ
未使用)ため初版では空のリストで動作する。

### 4.5 完了条件

`vuln-server.elf` を入力に CFG JSON が生成され:
- `rop_step` の ret(0x10688 + offset)が `kind=ret` でエントリされる
- `main` から `handle` への call が `kind=call, target=...` で列挙される
- 全 conditional branch の `targets` リストが正しい

### 4.6 規模

- Python objdump 版: 1〜2 日
- C++ libelf 版: +3 日

研究デモは Python 版で十分。

---

## 5. Phase 6: Verifier への CFG checker 追加

### 5.1 変更対象

`keystone/examples/monitor-rop/verifier/verify.cpp`

### 5.2 入力拡張

```
monitor-verify <report.json> [<dev-pubkey-hex>]
                              [--cfg <cfg.json>]
                              [--binary <elf>]
```

`--cfg` と `--binary` が両方与えられたら CFG 検証モード。
無ければ既存の表示モード(後方互換)。

### 5.3 検証ロジック疑似コード

```cpp
struct CfgCheckResult {
  bool valid;
  std::vector<std::string> violations;  /* 検出した逸脱の詳細 */
};

CfgCheckResult check_trace(const monitor_report& r,
                            const Cfg& cfg,
                            const std::vector<uint8_t>& binary_image)
{
  CfgCheckResult result{true, {}};

  /* 1. binary measurement 一致確認 */
  auto observed_hash = sha256(binary_image);
  if (memcmp(observed_hash, r.expected_binary_hash, 32) != 0) {
    result.violations.push_back("binary hash mismatch");
    result.valid = false;
    return result;
  }
  if (memcmp(observed_hash, cfg.binary_hash, 32) != 0) {
    result.violations.push_back("CFG file is for a different binary");
    result.valid = false;
    return result;
  }

  /* 2. WRPTR で entries を時系列順にソート */
  auto entries = sort_by_time(r.entries, r.depth, r.snapshot_wrptr);

  /* 3. shadow stack で path 検証 */
  std::vector<uint64_t> shadow_stack;

  for (size_t i = 0; i < entries.size(); i++) {
    const auto& e = entries[i];
    auto* branch = cfg.find_branch(e.from);

    if (!branch) {
      /* CFG にエントリがない PC → binary 外 (libc 等) または不正 */
      result.violations.push_back(format("entry %zu: no branch at %#lx", i, e.from));
      continue;
    }

    switch (e.type) {
      case CTR_TYPE_DIRECT_CALL:
        if (branch->kind != "call" || branch->target != e.to) {
          result.violations.push_back(...);
          break;
        }
        shadow_stack.push_back(branch->ret_addr);
        break;

      case CTR_TYPE_RETURN: {
        if (shadow_stack.empty()) {
          /* window が enter mid-execution したケース。許容。 */
          continue;
        }
        auto expected = shadow_stack.back();
        shadow_stack.pop_back();
        if (expected != e.to) {
          result.violations.push_back(format(
            "entry %zu: ret 0x%lx -> 0x%lx but shadow stack expected 0x%lx",
            i, e.from, e.to, expected));
        }
        break;
      }

      case CTR_TYPE_INDIRECT_CALL:
        if (!contains(branch->possible_targets, e.to)) {
          result.violations.push_back(...);
          break;
        }
        shadow_stack.push_back(branch->ret_addr);
        break;

      case CTR_TYPE_TAKEN_BRANCH:
      case CTR_TYPE_NONTAKEN_BRANCH:
        if (!contains(branch->targets, e.to)) {
          result.violations.push_back(...);
        }
        break;

      /* DIRECT_JUMP / INDIRECT_JUMP も同様 */
    }
  }

  result.valid = result.violations.empty();
  return result;
}
```

### 5.4 ROP 攻撃時の動作

我々の `rop_step` chain に対して:

- entry: `from=0x10690, to=0x10688, type=RETURN`(rop_step の ret から rop_step 本体へ)
- shadow_stack の top: handle() 内 callsite の ret_addr(例えば 0x107a4)
- expected: 0x107a4
- observed: 0x10688(rop_step)
- **不一致** → violation 報告

CFG 検証は **ROP の本質的特徴(saved ra の偽造)を直接捕捉する**。

### 5.5 出力例

```
=== CFA Verification ===
Binary measurement: SHA-256 3a2f1e... (matches expected)
Trace entries: 256
Reordered by WRPTR: ✓
Shadow stack initialized: empty (mid-execution start, OK)

✗ VIOLATION at entry 142:
    type=RETURN
    from=0x10690 (rop_step)
    to=0x10688 (rop_step)
    Branch type at 0x10690: RET
    Shadow stack expected return target: 0x107a4 (handle+0xe0)
    Observed return target:              0x10688 (rop_step)
    ⇒ Saved RA was overwritten — control-flow violation confirmed.

✗ VIOLATION at entry 143: (similar)
... (24 violations from gadget chain)

Result: TRACE INVALID (24 violations in 256 entries)
Verdict: *** ROP ATTACK DETECTED via CFG mismatch ***
```

### 5.6 完了条件

- 正常 daemon の trace は valid 判定
- ROP 攻撃後の trace は具体的な violation 行を出力
- false positive ゼロ(CFG 解析が正しい範囲で)

### 5.7 規模

2〜3 日。

---

## 6. Phase 7: ビルド統合 + デモ更新

### 6.1 CMake 統合

`examples/untrusted-rop/CMakeLists.txt`:

```cmake
add_custom_command(
  TARGET vuln-server POST_BUILD
  COMMAND ${KEYSTONE_SDK_DIR}/tools/cfg_extract.py
          ${vuln-server} ${CMAKE_CURRENT_BINARY_DIR}/vuln-server.cfg.json
)
add_keystone_package(...
  ...
  ${CMAKE_CURRENT_BINARY_DIR}/vuln-server.cfg.json)
```

### 6.2 monitor-rop eapp 更新

OCALL_GET_BINARY_HASH を追加し、host から daemon ELF の SHA-256 を受け取る。
報告書に embed。

### 6.3 run-from-host.sh 更新

```bash
# Step 6 (新規): host が daemon binary の hash を OCALL 経由で渡す
# (orchestration script 拡張)

# Step 7 (新規): CFG ベース verify
$SSH 'monitor-verify /tmp/mon/pkg/report.json \
        --cfg /tmp/rop/pkg/vuln-server.cfg.json \
        --binary /tmp/rop/pkg/vuln-server'
```

### 6.4 README 更新

`examples/untrusted-rop/README.md`:
- workflow に CFG 抽出ステップ追加
- 出力例を CFA verification に置換

### 6.5 完了条件

end-to-end で以下が再現可能:
- 正常 daemon: TRACE VALID
- ROP 攻撃後 daemon: 具体的 violation を伴う TRACE INVALID 判定

### 6.6 規模

1 日。

---

## 7. リスクと既知の課題

| リスク | 対処 |
|--------|------|
| Indirect call の forward edge enumeration が困難 | デモ用 daemon は関数ポインタ未使用で済む。論文では「static analysis でカバー、動的 dispatch は future work」と明記 |
| Snapshot 256 entry は短時間 window | shadow stack underflow を許容(window 開始時点の ra は不明)、entry 数の制約を documentation で明示 |
| WRPTR で時系列復元しても、CTR は同 hart の history のみ | satp フィルタ(別 phase)が必要だが、まず単一プロセスのケースで OK |
| CFG 抽出が ELF format 依存 | 初版は `objdump` ベースの Python で簡素化。本格化は libelf C++ |
| ROP attacker が CFG-aware に gadget を選ぶ | "data-only attacks" や "control-data only" は CFA でも検出不可。論文の限界として明記 |
| signal handler / setjmp による合法な ra 変更 | デモ daemon では未使用。一般化は future work |
| 共有ライブラリ呼び出し | static binary 限定。dynamic linking は future work |
| **live snapshot pipeline で daemon の trace が取れない** | **Phase 8 で対応(本ドキュメント §12)** |

---

## 7.5 live snapshot pipeline の制約(Phase 7〜8 を経た現状)

Phase 7 で初めて表面化し Phase 8 で部分的に解決された
「daemon の specific snapshot を SM ring から確実に取り出すのが難しい」
という制約について、本節で history と現状を残す。

### 7.5.1 観測される現象

`run-from-host.sh` を回したときの典型挙動:

1. daemon が起動・攻撃を受け、`win()` に到達
2. ホストから daemon PID を取り、`KEYSTONE_IOC_GET_PROC_SATP` で
   satp(例: `0x80000000000828da`)を解決
3. monitor-runner に `--daemon-pid` 経由で渡す
4. eapp が `OCALL_GET_BINARY_INFO` で hash + text_base + text_size +
   `target_satp` を受け取る
5. SBI `get_ctr_snapshot_by_range` を呼び、satp filter で SM が ring
   を新 → 古に走査し、該当 snapshot があれば返す
6. **多くの場合 found=0** で、eapp は fallback の `get_ctr_snapshots`
   を呼んで最近の(eapp 自身/loader/runtime の)snapshot を取って署名
7. verifier は trace と CFG が合わないため
   `*** CONTROL-FLOW INTEGRITY VIOLATION DETECTED ***` を出力

attestation が「signed evidence の trace は CFG に合致しない」と言って
いる点は技術的に正しい(signed trace は実際 CFG と一致しない)が、
「daemon の ROP 攻撃を捕まえた」という強い論証にはなっていない。

### 7.5.2 なぜ daemon snapshot が取れないか

Phase 8 で satp filter を入れたことで「PC 範囲衝突」「eapp 自身の satp
混入」の二問題は解消した。しかし時間的な問題が残る:

- **Ring のローテーションが速い**: per-trap hook は 1 trap = 1 snapshot
  で、4 vCPU + Linux 通常運用 + SSH session で kHz オーダーの trap が
  走る。256 slots は 1 秒未満で一周する。
- **daemon は攻撃後ほぼ無活動**: `win()` が `for (;;) pause()` だと
  daemon は kernel block。U-mode 分岐が出ないので daemon-tagged な
  snapshot が新規に作られない。攻撃直後に取れた価値のある snapshot
  は数 100 ms 以内に上書きされる。
- 暫定対策として `win()` を busy loop + 周期的 `getpid()` に変更し、
  daemon-satp の snapshot が継続的に ring に積まれるようにしたが、
  monitor-runner の起動オーバーヘッド(SSH + 解凍 + enclave create)
  の間に十分な数の trap が他 hart で走るため、結局 daemon snapshot は
  evict されがち。

### 7.5.3 Phase 8 で解決した部分

- daemon PID から Linux satp 値を取り出す経路:
  `KEYSTONE_IOC_GET_PROC_SATP(pid)` ioctl + host runner 経由で eapp
  まで passthrough。
- SM 側 satp filter:
  `sbi_sm_get_ctr_snapshot_by_range(..., target_satp)` で
  `s->satp == target_satp` のものだけ採用。`target_satp == 0` のとき
  は Phase 7 ヒューリスティックモードに fall back。
- これにより loader/runtime と daemon を address range だけで区別する
  必要がなくなった。**「もし daemon の snapshot が ring 上にあれば、
  確実にそれが選ばれる」**ところまでは到達。

### 7.5.4 残る gap と Phase 9 への引き継ぎ

ring 上に daemon snapshot が「居るかどうか」のレースが残る。これを
構造的に解消するには SM 側で daemon 由来の snapshot を ring とは別の
preserved buffer に自動コピーする必要がある(§13 の Phase 9 計画)。

Phase 6 の `monitor-cfg-test` self-test では「daemon の trace が
手に入れば ROP は確実に検出できる」ことが既に示されている。Phase 9
のキャプチャ確実化が入れば自動的に live demo も成立する。

---

## 8. スケジュール感

| Phase | 内容 | 規模 |
|-------|------|------|
| 4 | SM 簡素化 + WRPTR + binary hash | 0.5〜1 日 |
| 5 | CFG 抽出ツール(Python objdump 版) | 1〜2 日 |
| 6 | Verifier の CFG checker | 2〜3 日 |
| 7 | 統合 + デモ更新 | 1 日 |
| **計** | | **5〜7 日** |

C++ + libelf で本格化するなら +3〜5 日。研究デモは Python 版で十分。

---

## 9. 期待される評価改善

| 軸 | Phase 1〜3+D 完了 | Phase 4〜7 完了後 |
|----|-------------------|-------------------|
| アーキテクチャ的新規性 | 7/10 | **9/10**(HW-CTR を CFA の data source にする論文性) |
| 検出 robust 性 | 4/10 | **8/10**(heuristic 排除、CFG 真理に基づく判定) |
| 実装品質 | 6/10 | **7/10**(SM 簡素化、debug 出力削除) |
| 論文書ける材料 | 6/10 | **9/10**(Phase 1 + CFA verifier の組み合わせは新規性高) |

---

## 10. 着手順

1. **Phase 4 から始める**(SM 整理は短く、すぐ「raw trace 中心」の形が見える)
2. **Phase 5 と 6 は独立に進められる**(CFG ツール ↔ verifier は JSON 経由)
3. **Phase 7 で統合**

各 Phase は前の Phase に依存するが、Phase 5 と 6 は並行可能。

---

## 11. 関連ドキュメント

- **Ssctr 前提知識**: [`ssctr-primer.md`](./ssctr-primer.md) — CSR 群、SISELECT/SIREG indirect access、WRPTR、分岐 type 16 種、Smstateen 連携を本書を読む前の background として
- システム全体の俯瞰: [`system-overview.md`](./system-overview.md) — Phase 1〜9 後のスナップショット
- 前段: [`untrusted-rop-design.md`](./untrusted-rop-design.md) — Phase 1〜3 + C + D の設計
- 過去の CFA 設計(削除済): `keystone-before/docs/cfa-*.md` — ソフト計装ベースの旧設計、性能不足で破棄。本プランは CTR を data source に置くことで性能問題を回避する
- 関連研究系列: C-FLAT, LO-FAT, ScaRR, BLAST, ATRIUM, TRACES — HW-assisted CFA の流れ。本研究は **mstateen0 による HW-enforced CTR isolation** が独自の貢献

---

## 12. Phase 8: satp passthrough(完了)

### 12.1 何を入れたか

§7.5 を解消するため、daemon の Linux satp 値を host runner から SM
までパススルーする経路を実装した。

#### keystone-driver: pid → satp ioctl

`linux-keystone-driver/keystone-ioctl.c` に
`keystone_get_proc_satp(struct keystone_ioctl_get_proc_satp *)` を
追加。`pid_task(find_vpid(pid))->mm->pgd` から
`(8 << 60) | (__pa(pgd) >> PAGE_SHIFT)` で satp を組み立てて返す。

**permission**: `capable(CAP_SYS_PTRACE)` のみ。本来は
`ptrace_may_access(task, PTRACE_MODE_READ_REALCREDS)` を使いたいが、
RISC-V 6.14 の stock kernel ではこのシンボルが `EXPORT_SYMBOL_GPL`
されておらず module から呼べない。demo は root 実行なので capability
チェックで十分。production deployment では kernel 側にパッチを当てて
`EXPORT_SYMBOL_GPL(ptrace_may_access)` するか同等の独自チェックを
書く必要がある。

定義: `sdk/include/shared/keystone_user.h`
```c
#define KEYSTONE_IOC_GET_PROC_SATP \
  _IOWR(KEYSTONE_IOC_MAGIC, 0x10, struct keystone_ioctl_get_proc_satp)

struct keystone_ioctl_get_proc_satp {
  __u32 pid;          /* IN  */
  __u32 reserved;
  __u64 satp;         /* OUT */
};
```

#### host runner / eapp / SM の流路

- `examples/monitor-rop/host/runner.cpp` に `--daemon-pid <N>` を追加。
  この値を ioctl に渡して satp を取得し、`struct binary_info` の
  新フィールド `target_satp` に格納して eapp に OCALL で流す。
- `examples/monitor-rop/eapp/main.c` は受け取った `target_satp` を
  そのまま新 SBI 引数として SM に渡す。
- `sm/src/enclave.c::get_ctr_snapshot_by_range` が `target_satp != 0`
  のとき ring を newest-first に走査し `s->satp == target_satp` の
  ものを採用する。`target_satp == 0` のときは Phase 7 ヒューリスティック
  モードに fall back する後方互換動作。
- SBI 番号: `SBI_SM_GET_CTR_SNAPSHOT_BY_RANGE` の `a4` に
  `target_satp` を載せる。runtime syscall `RUNTIME_SYSCALL_GET_CTR_
  SNAPSHOT_BY_RANGE` も `arg5` で同値を流す。`SYSCALL_6` マクロを
  新設して `a5` まで使う。

#### orchestration

`examples/untrusted-rop/run-from-host.sh` がステップ4で `ps` の出力から
daemon PID を抽出し、ステップ5c の monitor-runner に `--daemon-pid` を
渡す。

### 12.2 動作確認結果(2026-04-30)

QEMU 上の end-to-end 実行で:

- `[host] daemon binary hashed (SHA3-256) text=[0x10210, +0x5af78)
  satp=0x80000000000828da (pid=225)` — pid → satp 解決が成功
- monitor enclave が SBI を正しく発行(`target_satp` まで到達)
- 多くの試行で `get_ctr_snapshot_by_range` が `found=0` を返し、
  fallback の `get_ctr_snapshots` が eapp/runtime の snapshot を取得
- それでも attestation chain は valid、binary hash も valid、
  verifier は trace 内容と CFG の不一致を violation として flag

つまり satp passthrough 自体は配線通り動いており、SM ring 上に
daemon-tagged snapshot が居れば確実に選ばれる状態になった。残る問題は
**「ring 上に居るかどうか」のタイミング問題**で、Phase 9 で扱う。

### 12.3 副次的な改善

Phase 8 作業中に発見・修正したクリーンアップ:

- `sm/src/sm-sbi-opensbi.c` の per-SBI `sbi_printf("[SM] ctr_snapshot
  [%u] funcid=...")` を削除(Phase 4 で消し漏れていたデバッグ出力。
  数 kHz の SBI 上で console を飽和させ kernel `hrtimer` が遅延した)。
- `examples/untrusted-rop/vuln/server.c` の `win()` を `pause()` から
  busy-loop + 周期的 `getpid()` に変更(daemon の satp が継続的に
  snapshot に出るようにするため)。

---

## 13. Phase 9: SM 側 auto-preservation(完了)

### 13.1 解いた問題

§7.5.2 の通り、daemon の価値ある CTR snapshot は ring の kHz
ローテーションで数百 ms 以内に evict される。Phase 8 で satp
filter を入れても、ring 上にもう居ないものは取れない。SM が
ring とは別に保存する仕組みを Phase 9 で追加した。

### 13.2 実装(`sm/src/ctr_snapshot.c`)

- `s_nonencl[CTR_NONENCL_PRESERVE_SLOTS]` 配列を追加。1 slot ×
  `sizeof(ctr_snapshot)` ≈ 6 KiB。
- `ctr_snapshot_take()` のたびに `cpu_is_enclave_context() == false`
  の場合だけ `preserve_nonencl_snapshot()` を呼ぶ。SM が現在実行中
  の context を直接知っているので、別途 active-satp set を管理する
  必要はなかった(設計時の §13.2 案より簡素化)。
- 保存 policy: per-satp に **「最も深い snapshot」** を 1 つだけ
  記憶。新 snapshot が **strictly deeper** のときだけ overwrite。
- `get_ctr_snapshot_by_range` は `target_satp != 0` のとき先に
  `s_nonencl` を探し、ヒットすれば range cross-check を経て即返す。

#### 設計時に発覚した落とし穴

最初は `>=` 比較を使っていた。これだと daemon が同 depth の
frame を何度も produce すると **per-trap で 6 KiB sbi_memcpy が
走り、kHz 帯の SBI 上でカーネル boot 自体が進まなくなる**。OpenSBI
バナー出力にも到達しない symptom。`>` strict にすると、最初の
deep frame 1 つだけが固定化されるので memcpy は事実上一回限り
→ kernel boot 復活。

Slot 数を 8 から 1 へ縮めたのは BSS 拡張時に `0x801ff000` の
sanctum keys 領域を踏み越えるリスクを避けるため(2 MiB の
SM 領域は keys + kernel image 0x80200000 で天井がきつい)。

### 13.3 動作確認結果

QEMU 上で:

- `[host] daemon binary hashed (SHA3-256) text=[0x10210, +0x5af78)
  satp=0x8000000000083265 (pid=223)` — pid → satp 解決成功
- monitor enclave が SBI 経由で SM の preserve buffer を引き当て、
  daemon-tagged な snapshot を取得
- snapshot.satp の PPN(0x83265)が ioctl 値と一致(mode bits は
  Linux 側 Sv48+ASID と SM 側 Sv39 nominal の差で形式上ずれるが、
  PPN が同じなので同一プロセス断定可能)
- 全 30 entries が vuln-server `.text` 内 → verifier が
  `Trace entries checked : 30 / Violations : 0 / TRACE VALID` を出力

つまり「daemon の signed snapshot が verifier まで届く」状態に到達。
これは Phase 7+8 の最大の gap だった。

### 13.4 残課題(Phase 10 候補)

deepest-first policy の副作用として、攻撃直後 win() に入ってから
busy-loop が generate する depth=256 frame が「最初に保存された」
deepest entry になるため、その後の同じく depth=256 になる
attack-time frame は overwrite されない(strict `>` の帰結)。
demo の出力は post-attack busy-loop の `TRACE VALID` で終わる。

CFG checker の論証としては Phase 6 self-test の `RA HIJACK ...
(rop_step)` で代替できているので留保扱い。本質的に直すなら:

- content-aware policy(RETURN/CALL バランスが歪んだ frame を
  優先的に preserve)— 旧 ROP_LIKELY heuristic の SM 内部での
  復活に近い。重い。
- per-satp で **複数** frame を時系列で保持し、verifier 側で
  pick する。BSS をさらに食う。
- timing 改善(orchestration が攻撃直後 window 内で monitor-rop
  を起動)。Phase 9 の preserve buffer があれば数秒の余裕がある
  はずだが、実機で boot/exec オーバーヘッドが変動するため確実
  ではない。

論文向け実験データを取る段で改めて検討。
