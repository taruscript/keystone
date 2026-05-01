# Ssctr Primer — RISC-V Control Transfer Records

本研究の中核データ源である **RISC-V Ssctr 拡張**(Control Transfer
Records)の入門書。Ssctr に馴染みがない読者が `cfa-design.md` や
`system-overview.md` を読むときの前提知識を提供する。

## 1. Ssctr とは何か

Ssctr は RISC-V Privileged Architecture の **任意拡張**で、CPU が
**hardware で分岐履歴(branch trace)を ring buffer に自動記録する**
仕組みを提供する。Intel の Last Branch Records (LBR) や AMD の
Branch Sampling、ARM の Branch Record Buffer Extension (BRBE) と
同じ系統の facility。

### 何が記録されるか

各エントリは「control transfer 1 件」を表し、以下を含む:

- **source PC** — 分岐命令(`jal`, `jalr`, `beq`, ... `c.jr` 等)の
  アドレス
- **target PC** — 実際に飛んだ先のアドレス
- **branch type** — 16 通りに分類(direct call / return / taken
  branch / interrupt etc., §4 で詳述)
- **mispredicted bit** — branch predictor の予測が外れたかどうか

これを「最大 256 件まで」「ring buffer 形式」で hardware が自動的に
保持する。CPU は分岐するたびに最古エントリを上書き(rotate)する。

### 何の役に立つのか

伝統的には:
- **performance profiling** — どの hot loop が支配的か可視化
- **branch predictor デバッグ** — mispred 多発地点の特定

セキュリティ用途(本研究):
- **Control-Flow Integrity / Attestation の data source**
  Ssctr が記録する分岐は HW 由来で確実性が高く、時系列も保たれて
  いるため、観測した trace を vendor の静的 CFG と突き合わせれば
  ROP/JOP 系の異常を検出できる(`cfa-design.md` の主題)

## 2. 主要 CSR 群

Ssctr で関わる Supervisor / Machine CSR を列挙(本研究で使う
範囲):

| CSR | アドレス | 役割 |
|-----|---------|------|
| `sctrctl`        | 0x14e | recording 有効化 / mode 別マスク。例: `U_ENABLE` で U-mode 記録 |
| `sctrstatus`     | 0x14f | 現在の HW write pointer(WRPTR)+ frozen bit |
| `sctrdepth`      | 0x15f | ring 深さ。`0..7` で `2^N` エントリ(本研究では `4` = 256 entry) |
| `mstateen0` [CTR=54] | 0x30c | M-mode が CTR を専有するための gate(後述 §6) |
| `mstateen0` [SVSLCT=60] | 〃 | `siselect` 経由の indirect 系を S-mode に許可するか |

### CTR エントリ自体は CSR で直接読めない

256 entry × 24 byte = 6 KiB をすべて CSR にマップするのは現実的でない
ので、Ssctr は **SISELECT / SIREG** の indirect access を再利用する:

| CSR | アドレス | 役割 |
|-----|---------|------|
| `siselect` | 0x150 | アクセス対象 entry の index を選択(0x200..0x2ff) |
| `sireg`    | 0x151 | 選択された entry の `source` フィールド |
| `sireg2`   | 0x152 | 〃 `target` |
| `sireg3`   | 0x153 | 〃 `data`(branch type, mispred 等) |

つまり「entry N を読む」操作は:

```c
csr_write(siselect, 0x200 + N);   // 0x200 = CTR_ENTRIES_FIRST
src  = csr_read(sireg);            // bit 0 = VALID, 残り = source PC
tgt  = csr_read(sireg2);           // bit 0 = MISP, 残り = target PC
data = csr_read(sireg3);           // bits[3:0] = type, 他予約
```

実コードは `sm/src/ctr_snapshot.c::snapshot_read_entry()` を参照。

## 3. WRPTR — write pointer のセマンティクス

`sctrstatus.WRPTR` は「**HW が次に書き込む** entry の index」を
指す。256 entry depth なら 0〜255 の値。

- 起動直後(または SCTRSTATUS=0 リセット直後): WRPTR=0、entries 全て
  invalid
- branch 1 件発生: entries[0] に書かれ、WRPTR=1
- ...
- 256 件目: entries[255] に書かれ、WRPTR=0(wrap)
- 257 件目: entries[0] に書かれ(古いのを上書き)、WRPTR=1

つまり WRPTR=W のとき、

- **最古エントリ** は `entries[W]`(まだ wrap していなければ存在しない)
- **最新エントリ** は `entries[(W-1) mod 256]`
- 時系列順は `entries[W], entries[W+1], ..., entries[W-1]`(mod 256)

本研究の verifier は signed report の `snapshot_wrptr` フィールドを
使って `entries[]` を時系列順にソートする(`cfg_check.cpp::
reorder_by_wrptr`)。

### freezing

`sctrstatus.frozen` をセットすると HW 側の WRPTR 進行が停止し、
読み出し中の race condition を避けられる。本研究では使っていない
(SM の trap-entry hook が同期的に snapshot を取り、その直後
SCTRSTATUS=0 でリセットするため)。

## 4. 分岐タイプ(16 種)

`sireg3` の bits[3:0] が branch type を返す。Ssctr 1.0 spec に基づく
分類(`sdk/include/shared/rop_policy.h` の `CTR_TYPE_*` 定数と一致):

| code | 名前 | 何 |
|------|------|----|
| 0  | `NONE` | 無効エントリ(reserved) |
| 1  | `EXCEPTION` | 例外発生(trap) |
| 2  | `INTERRUPT` | 割り込み発生 |
| 3  | `TRAP_RET` | `mret` / `sret` |
| 4  | `NONTAKEN_BRANCH` | 条件分岐(`beq` 等)が taken にならなかった |
| 5  | `TAKEN_BRANCH` | 条件分岐 taken |
| 8  | `INDIRECT_CALL` | `jalr rd,rs1,imm` (rd ≠ x0) |
| 9  | `DIRECT_CALL` | `jal rd,imm` (rd ≠ x0) |
| 10 | `INDIRECT_JUMP` | `jalr x0,rs1,imm` (rs1 ≠ ra) |
| 11 | `DIRECT_JUMP` | `jal x0,imm` |
| 12 | `CO_ROUTINE_SWAP` | (補助、本研究では未使用) |
| 13 | `RETURN` | `jalr x0,ra,0` または `c.jr ra` |
| 14 | `OTHER_IND_JUMP` | 上記以外の indirect jump 系 |
| 15 | `OTHER_DIR_JUMP` | 上記以外の direct jump 系 |

### CFA 検出における意味

verifier (`cfg_check.cpp::check_trace`) は各 type に対し:

- **DIRECT_CALL / INDIRECT_CALL** → CFG の対応 callsite を確認、
  shadow stack に `ret_addr` を push
- **RETURN** → shadow stack を pop、`expected != observed` で
  `RA HIJACK` violation(= ROP の本質的特徴)
- **TAKEN_BRANCH / NONTAKEN_BRANCH** → CFG の `targets` リスト
  (taken 先 + fallthrough)に observed の `to` が含まれるか確認
- **DIRECT_JUMP / INDIRECT_JUMP** → CFG の `target` または
  `possible_targets` と一致するか
- **EXCEPTION / INTERRUPT / TRAP_RET / CO_ROUTINE_SWAP** →
  非同期イベント、shadow stack をリセット(trap で ra が破壊される
  ため)

## 5. depth と sample window

`sctrdepth` で ring 深さを設定する。本研究は最大値 `0x4` =
256 entry 深さ(QEMU の Ssctr 実装上限)。

`sctrstatus = 0` を書くと WRPTR を 0 にリセットする。entries の
中身は HW 的にはそのまま残るが、VALID bit はリセットされる(または
次の write でようやく valid に戻る)。

本研究の SM はこのリセットを **per-trap で行う** ことで「前回の
trap 以降の U-mode 分岐だけ」を毎回新鮮な window で取得できる
ようにしている(`ctr_snapshot.c::ctr_snapshot_take` 末尾の
`csr_write(CSR_SCTRSTATUS, 0)`)。

## 6. スコープ — per-hart, per-process view は software が作る

これは多くの読者にとって直観に反する重要な区別なので明示しておく:
**Ssctr の CTR ring は per-hart(CPU コアごとに 1 つ)**で、
**per-process ではない**。つまり naive に CTR を読むだけでは、A
プロセスの分岐と B プロセスの分岐が同じ ring に混在する。

### HW が知らないこと / やること

- **HW が知らない**: process ID, satp, ASID, kernel-vs-user context
  — これらは spec 上 CTR エントリには含まれない
- **HW がやる**: 自 hart で発生した、`sctrctl` で許可された privilege
  mode の分岐を、process boundary を意識せず順次記録

### per-process view を構築するトリック

本研究の SM が採る方針は **per-trap snapshot + satp tagging**:

1. **mode filter**: `sctrctl = U_ENABLE` で **U-mode 分岐のみ記録**。
   これだけで kernel branches が trace から除かれる
2. **per-trap snapshot**: M-mode trap entry hook で
   - その瞬間の `satp` を CSR から読む(trap 直前まで動いていた
     U-mode プロセスの page table)
   - CTR の中身を ring 1 slot にコピーし、`satp` を tag として付与
   - **`sctrstatus = 0` でリセット** → 次の sample window が新鮮に始まる
3. **キモ**: 「2 つの trap の間」に U-mode で動けるのは **必ず ただ
   1 つのプロセス**(process 切り替えは必ず trap を伴う)。よって
   snapshot N は「ある瞬間の satp = X が指すプロセスが、trap N-1 と
   trap N の間に発行した分岐の trace」と一意に解釈できる
4. **per-process query**: `get_ctr_snapshot_by_range(target_satp)` が
   ring を走査し `s->satp == target_satp` の slot だけ返す。これで
   「daemon 由来の trace だけ取り出す」が成立する

つまり質問「特定プロセスの Ssctr を見たい」の答えは:

- **HW level**: 不可。Ssctr は per-process tag を持たない
- **SW mediated**: 可。trap 境界 + satp tag で per-process window に
  分割して再構築する。これが SM が per-trap hook と satp filter を
  実装する理由

### 帰結する制約 / 注意点

- **CTR が一周する**: 1 trap window が 256 分岐を超えると古い分岐は
  上書きされる。CPU-bound プロセス(syscall を打たない長いループ)
  は trap 頻度が低く、古い history を失いやすい
- **multi-hart**: SM の `s_ring` は global だが、CTR 自体は
  per-hart。同じプロセスが複数 hart で動くと、snapshot は hart ごと
  に独立した stream から取られたものが混在する。本研究の demo は
  単一プロセス・単一 socket scenario なので顕在化しないが、
  multi-thread daemon を attest する場合は trace の解釈が複雑化する
- **kernel mode の不可視性**: `sctrctl=U_ENABLE` の選択により S-mode
  分岐(kernel そのもの)は trace に出ない。kernel 内 ROP は本仕組み
  では検出できない。逆にこの選択のおかげで daemon の syscall path が
  kernel 分岐で覆い隠されずに済む
- **trap-rate 依存**: per-trap snapshot は trap が起きたときだけ
  発火する。idle に近いプロセスは長時間 sample されない。Phase 2 で
  per-trap hook(timer + IPI + ecall + exception)を入れているので
  実用上は kHz オーダーで sample が走るが、trap の少ない hart では
  視野が狭くなる

### なぜ per-CPU 設計なのか(spec 設計者視点)

CPU 設計上、process ID を CTR に持たせると:

- HW が context switch を理解する必要がある(satp watcher 等)
- ASID は再利用されるので一意な ID にならない
- record 単価のサイズが増える

これらを避けるため Ssctr は「**per-hart の生 stream**」というシンプル
な記録に留め、context 識別は software に委ねる設計になっている。
本研究の per-trap snapshot + satp tagging はこの分担に乗っかって
per-process view を再構築している、と整理できる。

## 7. Smstateen との連携 — M-mode 専有

ここが本研究のセキュリティモデルの根幹。

**問題**: kernel-rooted attacker が S-mode から `csrw sctrctl, 0` を
実行できると、CTR を停止させて検知を回避できる。Ssctr 単独では
S-mode は CTR-related CSR にフルアクセスできる。

**解**: Smstateen 拡張の `mstateen0[CTR]` (bit 54) を 0 にすると、
M-mode 以外から CTR-related CSR(sctrctl/status/depth + indirect
access)へのアクセスが **HW で illegal-instruction trap に**なる。
さらに `mstateen0[SVSLCT]` (bit 60) を 0 にすると、`siselect` 経由
の indirect access も S-mode から閉じる。

本研究の SM は boot 時に `keystone_ctr_init()`(`sm/src/thread.c`)で:

```c
csr_clear(mstateen0, SMSTATEEN0_CTR | SMSTATEEN0_SVSLCT);
csr_write(sctrctl, CTRCTL_U_ENABLE);    // U-mode のみ recording
csr_write(sctrdepth, SCTRDEPTH_MAX);    // 256 entry
csr_write(sctrstatus, 0);
```

これで:

- M-mode (= SM) は CTR を自由に読み書きできる
- S-mode (= Linux kernel) と U-mode (= daemon) は触ろうとすると
  illegal instruction で trap → SM が拒否
- Phase 1 で実装した「**構造的に堅牢な専有**」の正体

`KEYSTONE_DEBUG_TAMPER_SIM=1` ビルドの C デモ(Step C)では SM が
わざと CTR-related CSR を不正値に書き換える攻撃をシミュレートし、
次の snapshot で `CTR_ALERT_SCTRCTL_DRIFT` が立つことを確認できる。
これは Smstateen による HW 防御の補完(SM 自身が compromised された
場合の最後の砦)。

## 8. 本研究での使い方マッピング

| Ssctr 機能 | 本研究の使用箇所 |
|------------|-------------------|
| recording on/off (`sctrctl`) | `sm/src/thread.c::keystone_ctr_init` で `U_ENABLE` 設定 |
| depth 設定 (`sctrdepth`) | 〃 で 256 entry に固定 |
| WRPTR (`sctrstatus`) | `ctr_snapshot.c::ctr_snapshot_take` で取得 → snapshot に保存 → verifier で時系列 reorder |
| entry 読み出し (siselect/sireg) | 〃 で 256 entry を順に読み出し |
| reset (`sctrstatus = 0`) | 〃 末尾で次 window 用にリセット |
| HW 専有 (`mstateen0[CTR]`) | 〃 init 時に S-mode を遮断 |
| 分岐 type 分類 | `cfg_check.cpp::check_trace` で CFG と照合 |
| tamper drift 検知 | `ctr_snapshot.c::snapshot_check_baseline` で `sctrctl` 等を毎回確認、変更があれば alert |

## 9. spec 参照と仕様ステータス

- 公式 spec: [riscv-control-transfer-records (Ssctr 1.0 frozen)](
  https://github.com/riscv/riscv-control-transfer-records)
- 関連拡張:
  - **Smstateen** (`mstateen0`) — Ssctr のアクセス制御に必須
  - **Sscsrind** (`siselect`/`sireg*`) — indirect CSR access
  - **Smcsrind** — M-mode 用の同等機能(本研究では使わない)
- QEMU 実装ステータス: 10.0+ で Ssctr/Smstateen/Sscsrind がサポート。
  本研究の `make run` 系は CPU フラグで明示的に有効化(`smstateen=true,
  smcsrind=true,sscsrind=true,smctr=true,ssctr=true,sscofpmf=true`)
- 実 silicon: 2026 年現時点で量産チップでの広範な実装はまだ。SiFive
  P870、ベンダ独自の研究 chip 等で部分実装がある程度。

## 10. 似て非なる facility との比較

| facility | プロビジョン | depth | type 分類 | 専有手段 |
|----------|------------|-------|-----------|----------|
| **RISC-V Ssctr** | spec | 〜256 | 16 種 | mstateen0 (smstateen) |
| Intel LBR | x86 MSR | 32(代表) | あり | MSR 直接アクセス、SMM 専有可 |
| Intel PT | hardware tracing | 連続 stream | type 別記録 | SMM/VMM 経由 |
| AMD BRS | x86 MSR | 16 | あり | MSR |
| ARM BRBE | ARMv9 拡張 | 〜64 | あり | EL2/EL3 |

本研究は「Smstateen で M-mode 専有を **HW 強制**」「Keystone enclave
で signed report 発行」を組み合わせる点が、他 architecture でも
類似系統で取り得る設計だが、特にオープン仕様の RISC-V 上で結実
させた最初の研究例の一つになる予定。

## 関連ドキュメント

- システム全体: [`system-overview.md`](./system-overview.md)
- 設計詳細: [`cfa-design.md`](./cfa-design.md)
- Phase 1 の SM 専有実装: `sm/src/thread.c::keystone_ctr_init`
- snapshot 取得実装: `sm/src/ctr_snapshot.c`
