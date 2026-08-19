# Untrusted-Side ROP Attestation 設計書

> **Security status (2026-07-06):** 本文は実装履歴を含むが、悪意ある
> S-mode OSに対するsecurity claimとしては使用できない。TVM以前のsatp
> 誤帰属、OS操作可能なwatch/freeze、frame continuity等の監査結果は
> [`cfa-security-audit.md`](./cfa-security-audit.md)を参照し、同文書の
> threat model/claim修正文を優先すること。

Keystone 上の **Untrusted Linux プロセス** を対象に CTR (RISC-V Ssctr) を用いた
ROP 検知と Enclave による署名済みレポート発行を行う設計。

現在の実装は「Enclave 内に脆弱コードを置いて Enclave 自身を attest する」モデル
(`examples/telnet-rop`)だが、本設計では検知対象を**通常の Linux プロセス**へ移し、
Enclave を**監視・署名エンジン**として使う構成へ転換する。

---

## 0. 実装ステータス(2026-04-30 時点)

| Phase / Step | 内容 | 状態 |
|-------------|------|------|
| **Phase 1** | SM が CTR 専有(`mstateen0[CTR]=0`)、S-mode から HW で trap | ✓ 実装・QEMU 検証済み |
| **Phase 2** | snapshot ring + per-trap hook + alert 検知 | ✓ ring 256 slots、preserved evidence buffer 含 |
| **Phase 3 (A)** | monitor enclave + Ed25519 署名済みレポート | ✓ `examples/monitor-rop/` |
| **Step C** | tamper シミュ → `ALERT_SCTRCTL_DRIFT` 遠隔検証 | ✓ `KEYSTONE_DEBUG_TAMPER_SIM=1` |
| **Step D** | untrusted Linux プロセスの ROP 検知 end-to-end (heuristic) | ✓(Phase 4 で heuristic 撤去済) |
| **Phase 4** | SM heuristic 撤去 + WRPTR + binary hash | ✓ コミット `3d40576`, `7bd1b08` |
| **Phase 5** | CFG 抽出ツール `sdk/tools/cfg_extract/cfg_extract.py` | ✓ コミット `d2a59ec` |
| **Phase 6** | Verifier の CFG checker + self-test | ✓ コミット `3018b5d`。`monitor-cfg-test` で `RA HIJACK ... (rop_step)` を実証 |
| **Phase 7** | 配線統合(SBI / OCALL / CMake / orchestration) | ✓ 配線完成 |
| **Phase 8** | satp passthrough(`KEYSTONE_IOC_GET_PROC_SATP` + SBI satp 引数) | ✓ 配線済。pid → satp 解決と SM 側 satp filter まで動作 |
| **Phase 9** | SM 側 per-satp auto-preservation(snapshot eviction race 解消) | ✓ 実装済(コミット `dc713d8`)。daemon snapshot が verifier まで届く |

### 現状の論証

- 検出ロジックの正しさは **Phase 6 の self-test** で証明済
  (合成 trace に対し `RA HIJACK ... (rop_step)` を出力)
- live pipeline は **Phase 4〜9 で配線完了**、daemon 用の binary hash・
  CFG・WRPTR・target_satp を載せた署名付きレポートが verifier に届く
- end-to-end で daemon 由来 snapshot が CFG verifier に届き判定される
  状態に到達(`TRACE VALID` 出力例で確認済)
- 攻撃時の CTR 状態を **特定的に** 捕捉する policy は留保
  (現実装は post-attack busy-loop の frame を locking-in する)
  。論証強度は Phase 6 self-test で代替済 → 実験段で再考予定
  ([cfa-design.md §13.4](./cfa-design.md))

### この document の位置づけ

本 design は Phase 1〜3 + C + D の設計を記録する。Phase 4 以降の
詳細は **[cfa-design.md](./cfa-design.md)** を参照(同 doc の
§実装ステータス で全 Phase 進捗を一覧化している)。

---

## 1. 目的

- 通常の Linux プロセス(例: ネットワークデーモン、パーサ)が ROP 攻撃を受けたとき、
  ハードウェア (CTR) で取得した分岐履歴から検知する。
- 検知レポートに **Enclave の sealed key で Ed25519 署名** を付与し、
  リモート検証者が「Linux カーネルが侵されていても」結果を信じられるようにする。
- 攻撃者(= untrusted 側を掌握した adversary)による **CTR 監視の無効化を不可能にする**。

---

## 2. 背景: 現実装との差分

| 観点 | 現実装 (Enclave-side) | 本設計 (Untrusted-side) |
|------|----------------------|------------------------|
| 攻撃対象 | eapp(Scrofa Note 等) | Linux ユーザ空間プロセス |
| CTR が記録するもの | enclave 入域後の eapp 分岐 | untrusted の U-mode 分岐 |
| 検知の引き金 | eapp が `attest_enclave` を呼ぶ | (要設計) M-mode 周期 + Enclave 要求 |
| 信頼の根 | Enclave + SM | **SM が CTR を専有 + Enclave が署名** |
| 攻撃者の能力 | enclave 内コード実行のみ | **Linux kernel root 権限まで** |

---

## 3. 脅威モデル

### 3.1 攻撃者にできること
- untrusted Linux 上の任意のプロセスを侵害(ROP / RCE)
- カーネルモジュールのロード / カーネルメモリ書き換え
- S-mode CSR の任意操作(`sctrctl`, `sctrdepth`, `sctrstatus` を含む)
- ユーザ空間のあらゆる解析ツール(perf, eBPF)の停止・改ざん

### 3.2 攻撃者にできないこと(前提)
- M-mode (Security Monitor) の改ざん
- PMP で保護された SM 領域の読み書き
- Enclave 内の sealed key の取り出し
- Ed25519 鍵ペアの偽造

### 3.3 想定攻撃シナリオ
1. **検知回避**: ROP 直後に攻撃者が `csrw sctrctl, 0` で記録停止。
2. **証跡消去**: `sctrstatus=0` や CTR エントリ全 0 書きで履歴消去。
3. **設定改竄**: `sctrdepth` を最小に縮める / U-mode 記録を切る。
4. **解析パイプライン破壊**: perf / eBPF / 監視デーモンを kill。
5. **偽装レポート**: 自作の "ROP なし" レポートを正規に見せかける。

すべてを **M-mode + Enclave** で無効化することが本設計の主眼。

---

## 4. 設計目標

| ID | 目標 |
|----|------|
| G1 | CTR 制御 CSR への S-mode 書き込みを構造的に不可能にする |
| G2 | CTR 履歴を M-mode 保護領域へスナップショットし、untrusted から触れなくする |
| G3 | 解析と署名を Enclave 内で完結させる |
| G4 | 観測対象プロセスを `satp` で識別し、ノイズを減らす |
| G5 | パフォーマンス影響を周期 ≤ 100Hz で 5% 未満に抑える |

---

## 5. アーキテクチャ概観

```
┌──────────────────────────────────────────────────────────────┐
│                  Untrusted Linux                              │
│  ┌────────────┐  ┌────────────┐                              │
│  │ target proc│  │ other proc │   ← CTR は U-mode 分岐を記録 │
│  └─────┬──────┘  └────────────┘                              │
└────────┼──────────────────────────────────────────────────────┘
         │ ROP 発生
         │
   ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─
         │ M-mode timer / mtimecmp 周期
         ▼
┌──────────────────────────────────────────────────────────────┐
│              Security Monitor (M-mode)                        │
│  - CTR CSR を専有(mstateen0[CTR]=0 で S-mode から遮断)        │
│  - 周期スナップショット → SM 保護バッファ (PMP)                  │
│  - satp タグで「どのプロセスの履歴か」識別                       │
│  - 設定整合性検証(sctrctl / sctrdepth が初期値と一致するか)     │
└──────────────────────────────────────────────────────────────┘
         │ SBI: rop_attest_query(satp_target, nonce)
         ▼
┌──────────────────────────────────────────────────────────────┐
│                   Monitor Enclave                             │
│  - SM からスナップショット列を取得                              │
│  - ctr_rop.c の解析ロジックを流用 (ret/call 比、gadget chain)   │
│  - 結果を Ed25519 署名(enclave sealed key)                    │
│  - 署名済みレポートを host 経由で検証者へ                       │
└──────────────────────────────────────────────────────────────┘
                                   │
                                   ▼
                          [ Remote Verifier ]
```

---

## 6. CTR 改ざん防止(本設計の核)

### 6.1 攻撃面の整理

CTR 関連 CSR は以下。**S-mode から触れる限り、kernel root 権限で全部書ける**。

| CSR | 機能 | 攻撃時の悪用 |
|-----|------|-------------|
| `sctrctl` (0x14e) | U/S 記録 enable, モード設定 | 0 を書いて記録停止 |
| `sctrstatus` (0x14f) | WRPTR, FROZEN | 0 書きで論理クリア |
| `sctrdepth` (0x15f) | バッファ深度 | 最小値で履歴ほぼ消失 |
| `siselect`/`sireg*` | エントリ間接アクセス | 直接 0 上書きで証跡消去 |
| `mstateen0[54]` | S-mode への CTR 委譲 | M-mode 専管なので攻撃不可 |

### 6.2 G1: S-mode アクセスの構造的遮断

**SM 起動時に `mstateen0[54]=0` のまま固定**し、S-mode から CTR CSR を一切触らせない。

```c
/* sm/src/thread.c (現状) */
csr_set(CSR_MSTATEEN0, SMSTATEEN0_CTR | SMSTATEEN0_SVSLCT);  // ← これを廃止

/* 本設計 */
/* mstateen0[54] = 0 を維持。S-mode からの CTR CSR アクセスは
   illegal instruction trap となり、SM が判定する。       */
```

副作用:
- **既存の Linux perf branch-recording パッチが使えなくなる**(意図通り)。
- Linux からは `CTR not available` に見える。これでよい。
- enclave 自己 attestation 機能は別パスに切り出すか、SM 経由で間接化する。

S-mode が CTR CSR にアクセスを試みた場合:
- 通常のフローでは発生しない(Linux パッチを外す)。
- もし攻撃者がカーネル経由で発火させたら、SM の illegal-insn ハンドラで
  **「攻撃の試みあり」イベントを記録**(ログ + alert flag)。

### 6.3 G2: M-mode スナップショット

CTR の中身が untrusted から触れない以上、SM が「いつ・誰の履歴を」保存するかを決める。

#### 6.3.1 トリガ
- **timer interrupt**(`mtimecmp` 周期、初期値 10ms = 100Hz)
- **SBI 呼び出し境界**(SBI ecall に入った瞬間も snapshot)
- **trap 経由の M-mode 入域**(ページフォルト等)

#### 6.3.2 保存先
SM 専用領域(PMP `PMP_NO_PERM` 設定済み)に環状バッファ。

```c
/* 概念定義 */
struct ctr_snapshot {
    uint64_t mtime;          /* 採取時刻 */
    uint64_t satp;           /* 採取時の S-mode satp(プロセス識別) */
    uint32_t depth;          /* 有効エントリ数 */
    uint32_t reserved;
    struct rop_ctr_entry entries[256];   /* 既存の rop_policy.h 流用 */
};

#define SNAPSHOT_RING_LEN  64           /* 必要に応じて調整 */
static struct ctr_snapshot ring[SNAPSHOT_RING_LEN];
static uint32_t ring_head;
```

容量見積: 64 * (24 + 256*24) = **約 384 KB**。SM 領域 (`KEYSTONE_SMM_SIZE=0x200000`) 内で十分収まる。

#### 6.3.3 採取手順(M-mode timer ハンドラ内)
1. 現在の `satp` を読み、対象プロセスかフィルタ(後述 §8)。
2. `siselect`/`sireg*` で全エントリ走査(既存 `ctr_read_entry` 流用)。
3. snapshot 構造体に書き込み、`ring_head` 更新。
4. `sctrstatus = 0` で **CTR 側はクリア**(次周期で重複しないよう)。
5. `sctrctl = CTRCTL_U_ENABLE` を再設定(攻撃で 0 にされた可能性は§6.2で防止済みだが念のため)。

#### 6.3.4 設定整合性検証
各 snapshot 採取時に SM が:
```c
if (csr_read(CSR_SCTRCTL)   != CTRCTL_U_ENABLE ||
    csr_read(CSR_SCTRDEPTH) != SCTRDEPTH_MAX) {
    /* §6.2 で防いでいる前提だが、攻撃成功兆候としてフラグ立て */
    sm_alert_flags |= ALERT_CTR_TAMPER;
    csr_write(CSR_SCTRCTL,   CTRCTL_U_ENABLE);   /* 再設定 */
    csr_write(CSR_SCTRDEPTH, SCTRDEPTH_MAX);
}
```

このフラグは後段の attestation レポートに**改ざん試行ありビット**として載せる。

---

## 7. Enclave 署名フロー

### 7.1 Monitor Enclave とは
専用の `monitor-eapp` を 1 つ常駐させ、SM が貯めた snapshot を取りに行く役目を持つ。
sealed key (`dev_private_key` 派生) で Ed25519 署名する。

### 7.2 SBI インターフェース

新規 SBI 関数を SM に追加(既存の `attest_enclave` とは別エントリ):

| 名前 | 引数 | 戻り値 |
|------|------|--------|
| `sbi_keystone_rop_query` | `target_satp`, `since_mtime`, `out_buf`, `out_len`, `nonce` | snapshot 列 + nonce echo |

呼び出し可能なのは **enclave U-mode のみ**。SM 側で `cpu_state == CPU_IN_ENCLAVE` を確認。

### 7.3 解析と署名

`monitor-eapp` 内で:
1. SM から snapshot 列を取得。
2. 既存 `ctr_rop.c` の `sm_ctr_rop_analyze` 同等ロジックを enclave 側に移植して実行
   (もしくは SM 側で解析だけ済ませて結果を返す。後者の方が小さく速い)。
3. `rop_attest_data` 形式に詰める。
4. enclave 内 sealed key で Ed25519 署名。
5. host へ返す → リモート検証者へ。

### 7.4 既存 `ctr_rop.c` の扱い
- 解析ロジック (`ret_count`, `call_count`, `gadget_count`, 閾値判定) は
  そのまま流用可能。
- 入力を「現在の CTR」から「snapshot 配列」に差し替えるだけ。
- 関数を再利用可能な形に分離:
  - `ctr_rop_read_live(...)` ← 旧 API(enclave 自己 attest 用、残すなら)
  - `ctr_rop_analyze_buf(entries, n, out)` ← 新 API(snapshot 入力用)

---

## 8. 観測対象プロセスの識別

### 8.1 課題
CTR は CPU グローバルなので、**動いているプロセスすべて**が記録される。
解析ノイズを減らすため対象を絞りたい。

### 8.2 案: `satp` ベースのフィルタ
- Linux カーネルは攻撃下で信頼できないので、**カーネル協力なしで識別**したい。
- snapshot 採取時に `satp`(ページテーブルベース)も保存しておけば、
  enclave 側で「どの satp のエントリ列を解析するか」をフィルタ可能。
- 「target satp」をどう決めるかは別問題:
  - **設定経由**: enclave 起動時に host が proc 名→satp を渡す(信頼できないが目安として)。
  - **発見的**: 直近 N 周期で同一 satp の異常スコアが高いものを自動選択。
  - **すべて**: フィルタなし、全プロセスの分岐を解析。デモではこれで十分。

### 8.3 推奨初期実装
**全プロセス記録 + satp 保存 + 解析時に target satp でフィルタ**(host 提示)。
攻撃者は target satp を偽装できるが、それは「監視外の satp で動く」ことであり、
target アプリ自体の検知は逃げられない。

---

## 9. 既存コードからの差分

### 9.1 修正
| ファイル | 変更内容 |
|---------|---------|
| `sm/src/thread.c` | `enable_smode_ctr()` で `mstateen0[CTR]=1` を**やめる**。`swap_prev_smode_csrs()` の `ctr_clear_records()` を**条件付きに**(enclave 切替で untrusted 履歴を破壊しない) |
| `sm/src/sm.c` | `sm_init` で CTR をハード設定 (`sctrctl=U_ENABLE`, `sctrdepth=MAX`) し、以後 SM が排他管理 |
| `sm/src/ctr_rop.c` | `ctr_rop_analyze_buf()` を切り出し、入力を snapshot 配列に汎化 |
| `sm/src/enclave.c:642-652` | 既存の magic 検出は残す or 廃止(運用方針による) |
| `mkutils/plat/generic/run.mk` | QEMU フラグはそのまま(CTR 自体は使う) |

### 9.2 新規
| ファイル | 役割 |
|---------|------|
| `sm/src/ctr_snapshot.{c,h}` | 周期 snapshot 取得、ring buffer 管理 |
| `sm/src/sm-sbi.c` (追記) | `sbi_keystone_rop_query` ハンドラ |
| `sdk/include/shared/rop_policy.h` (追記) | snapshot 構造体・新 SBI 番号定数 |
| `examples/untrusted-rop/` | デモ。Linux 側の脆弱サーバ + monitor-eapp + verifier |

### 9.3 削除候補
- `overlays/keystone/patches/linux/0001-riscv-ctr-perf-branch-recording.patch`  
  → 本設計では Linux 経路を信用しないので不要。削除も可。
  研究用に残すなら「比較ベースライン」として位置付ける。

---

## 10. 段階的実装プラン

### Phase 1: SM が CTR を専有 ✓
- `mstateen0[CTR]=0` を維持
- `sm_init` で SM が `sctrctl`, `sctrdepth` を直接設定
- Linux からは CTR が見えなくなることを確認
- **実装**: `sm/src/thread.c`(`keystone_ctr_init()`)、`sm/src/sm.c`
- **検証**: `/tmp/probe`(U-mode csrr 0x14e → SIGILL)、`perf record -j any` 空、`/proc/cpuinfo` から ssctr 消滅

### Phase 2: 周期 snapshot ✓
- M-mode timer ハンドラに snapshot 採取を追加 → 後に **per-trap hook へ拡張**
- ring buffer(256 slots)に蓄積、SM 領域に格納
- alert 立った snapshot は **preserved evidence buffer** に COPY して ring 一周耐性を持たせる
- **実装**: `sm/src/ctr_snapshot.{c,h}`、`overlays/keystone/patches/opensbi/opensbi-keystone-ctr-mtimer-hook.patch`(現在は MTI 限定でなく全 trap で発火)

### Phase 3: SBI クエリと enclave 解析 ✓
- `SBI_SM_GET_CTR_SNAPSHOTS = 3007` を実装
- `monitor-eapp` が snapshot を取得し ROP 解析を実施
- **実装**: `sm/src/enclave.c`(`get_ctr_snapshots`)、`examples/monitor-rop/`

### Phase 4: 署名とリモート検証 ✓
- enclave 内で `attest_enclave` 経由 Ed25519 署名
- `examples/monitor-rop/verifier/verify.cpp` で検証
- **検証**: signed report の Signatures VALID 確認

### Phase 5: 改ざん耐性デモ ✓ (= Step C)
- `KEYSTONE_DEBUG_TAMPER_SIM=1` で `SBI_SM_TAMPER_SIM` を有効化
- SM が `sctrctl=0` を一瞬書いて snapshot 取得 → restore
- snapshot に `CTR_ALERT_SCTRCTL_DRIFT` が立ち、署名済みレポートで遠隔検証可能
- **実装**: `sm/src/sm-sbi.c`、`sm/src/ctr_snapshot.c`
- **検証**: monitor-rop の Alert flags = `0x2 [SCTRCTL_DRIFT]`

### Phase 6: untrusted-rop デモ ✓ (= Step D)
- 旧 `examples/telnet-rop` の eapp を **Linux ユーザ空間プロセス** に移植
- `examples/untrusted-rop/vuln/server.c`(脆弱 daemon)
- `exploit.py` で TCP 経由 ROP chain 送信
- ホストから `run-from-host.sh` で全自動実行
- **検出**: heuristic(`near_run >= 5` 連続近接 source RETURN)で `CTR_ALERT_ROP_LIKELY` 発火
- **検証**: monitor-rop レポートに `Verdict: *** ROP ATTACK DETECTED ***`
- ⚠ **限界**: heuristic の robustness は demo-tuned。CFA への移行を **Phase 7+** で計画
  → [cfa-design.md](./cfa-design.md) 参照

---

## 11. オープン課題

1. **周期コスト**: 100Hz × 256 エントリ走査の M-mode コストを実測する必要あり。
   高すぎる場合は depth=64 に落とすか、SBI 境界 + sparse sampling に切替。
2. **マルチコア**: CTR は hart ごと。snapshot ring も hart ごとに持つ必要あり。
   検知時はどの hart の履歴かタグ付けが必要。
3. **kernel-mode ROP**: 現設計は U-mode 分岐のみ。S-mode (kernel) ROP は対象外。
   `sctrctl.S` を有効にすると kernel 分岐も取れるが、ノイズ増・解析閾値要再調整。
4. **target 識別の信頼性**: §8 の `satp` ベース案は host が target 提示する前提。
   完全な「自己発見」は別ロジックが要る(本フェーズでは out of scope)。
5. **Side-channel**: CTR 自体が攻撃者から見えなくても、CPU 動作の遅延差で
   監視周期が推定される可能性。periodic jitter で緩和可。
6. **既存 enclave-self-attestation の互換**: `examples/telnet-rop` を残すなら、
   両モード共存(enclave 内 attest + untrusted 監視)を SBI レベルで分けて維持する。

---

## 12. ひとことで

> **CTR を SM が独占し(S-mode から触れない)、M-mode timer で snapshot を保護領域に貯め、Enclave がそれを取りに来て解析・署名する。**  
> attacker が Linux kernel を root しても、CTR を止めることも履歴を消すこともできない。
