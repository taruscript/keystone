# CTR-driven Control-Flow Attestation 設計書

`untrusted-rop-design.md` の続編。Phase 1〜3 + C + D で構築した
「SM が CTR を専有 → snapshot ring → enclave が署名」基盤の上に、
**ベンダー側が知る正規 CFG と verifier 側で照合する**形で ROP 検知を
rigorous 化する計画。Phase 4〜7 として実装する。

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

- 前段: [`untrusted-rop-design.md`](./untrusted-rop-design.md) — Phase 1〜3 + C + D の設計
- 過去の CFA 設計(削除済): `keystone-before/docs/cfa-*.md` — ソフト計装ベースの旧設計、性能不足で破棄。本プランは CTR を data source に置くことで性能問題を回避する
- 関連研究系列: C-FLAT, LO-FAT, ScaRR, BLAST, ATRIUM, TRACES — HW-assisted CFA の流れ。本研究は **mstateen0 による HW-enforced CTR isolation** が独自の貢献
