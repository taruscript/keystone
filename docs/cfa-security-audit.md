# CFA implementation security audit against a malicious S-mode OS

監査日: 2026-07-06  
対象: `phase10-wip` の実装と、その時点で生成済みの OpenSBI 1.1 /
Linux 6.14.11/QEMU virt 構成

## 結論

| 項目 | 監査時点の実装 | 本監査の変更後 |
|---|---|---|
| 異なる `satp` 間のCTR誤帰属 | **成立**。M-mode snapshot間でS-modeが自由に`csrw satp`できる | `mstatus.TVM`仲介により、異なる`SATP`値を跨ぐ窓は分割 |
| 悪意あるOSに対するtrusted process identity | **不成立** | **未解決**。TVMだけでは同一root page tableの変更・再利用を防げない |
| frame境界を使うpoisoned RET回避 | **成立**。空shadow stack上のRETをVALIDとして許容 | 対応CALLを証明できないRETは`INCONCLUSIVE` |
| captureの完全性・freshness | **不成立** | 一部fail-closed化したが、nonce付きcapture epoch/sequenceがなく未解決 |
| multi-hart安全性 | **不成立** | 未解決。CTRはper-hartだが保存構造は共有・無ロックでhart IDもない |

したがって、今回のTVM変更とRET検証変更を含めても、この実装を
「悪意あるS-mode OSに対して安全なper-process CFA」とは評価できない。
保証できるのは、より狭い次の範囲である。

1. S-modeからCTR CSRとCTR entry storageを直接変更できない。
2. TVM仲介後は、異なる`SATP`値の間でCTR windowを跨がせない。
3. 署名されたframe内で実際に検査できたCFG edgeの違反は検出できる。
4. 対応CALLが観測されていないRETを正常とは認定しない。

## 1. 実際のtrap/CSR経路

### 1.1 delegationとtrap vector

OpenSBI 1.1の`delegate_traps()`は次を設定する。

- `mideleg`: SSIP, STIP, SEIP（利用可能ならLCOFIPも）
- `medeleg`: instruction-address-misaligned, breakpoint, U-mode ECALL
- generic platformでは`SBI_PLATFORM_HAS_MFAULTS_DELEGATION`が既定で有効なため、
  instruction/load/store page faultも委譲

実走時の値は次だった。

```text
Boot HART MIDELEG : 0x0000000000003666
Boot HART MEDELEG : 0x0000000000f0b509
```

Linuxは`arch/riscv/kernel/head.S`で`stvec`を`handle_exception`へ設定する。
その後の入口は`arch/riscv/kernel/entry.S::handle_exception`であり、interruptは
`do_irq()`、U-mode ECALLは`do_trap_ecall_u()`、page faultは
`do_page_fault()`から`handle_page_fault()`へ進む。これらは通常M-modeを通らない。

Keystone enclaveへ切り替えると`sm/src/enclave.c`は`mideleg=0`、
`mtvec=trap_vector_enclave`へ変更し、hostへ戻るとSSIP/STIP/SEIPを再委譲して
`mtvec=_trap_handler`へ戻す。

### 1.2 syscall/page fault/interruptから`satp`更新まで

通常Linuxの経路は次である。

```text
U ECALL / delegated page fault / delegated S interrupt
  -> stvec=handle_exception
  -> do_trap_ecall_u / do_page_fault / do_irq
  -> exit pathまたはschedule()
  -> kernel/sched/core.c::__schedule()
  -> context_switch()
  -> switch_mm_irqs_off()
  -> arch/riscv/mm/context.c::switch_mm()
  -> set_mm()
  -> set_mm_asid() または set_mm_noasid()
  -> csr_write(CSR_SATP, ...)
  -> SRETで次のU-mode task
```

監査時点では`mstatus.TVM`を設定するコードがなく、上記`CSR_SATP` writeは
S-mode内で完結した。Linux hookは存在せず、仮に追加しても悪意あるOSは迂回できる。

### 1.3 timer経路

このQEMU構成は`s​stc=false`で、LinuxのRISC-V timer driverは
`sbi_set_timer()`を使う。S-mode ECALLはM-mode/OpenSBIへ入り、
`sbi_timer_event_start()`でmtimecmpを設定する。timer発火時はMTIPがM-modeへ入り、
OpenSBIがS-mode向けSTIPを生成し、STIP自体は`mideleg`によりLinuxへ入る。

`opensbi-keystone-ctr-timer-clamp.patch`はwatch中のdeadlineを
`now + 100000` tick（QEMUでは約10 ms）以内へ丸める。これはM-mode trapの
最大間隔を制限するが、同じ10 ms内でS-modeが複数回`satp`を変更することは
防がない。

## 2. snapshotが走る正確な条件

host側では`opensbi-keystone-ctr-mtimer-hook.patch`が
`sbi_trap_handler()`のdispatch前に`keystone_ctr_on_trap()`を呼ぶ。
SM初期化時に`ctr_snapshot_register_mtimer_hook()`がこのpointerを
`ctr_snapshot_take()`へ設定する。

従って対象はM-modeへ実際に入ったtrapだけである。

- S-mode ECALL（timer設定、Keystone SBI等）
- MTIP、MSIP、MEIP
- M-modeへ委譲されていないexception
- TVM変更後のS-mode `satp` access / `SFENCE.VMA`

一方、`medeleg`/`mideleg`されたU ECALL、page fault、STIP/SSIP/SEIPは
このhookを通らない。

`sm/src/sm-sbi-opensbi.c`はKeystone SBI handler内でも
`ctr_snapshot_take()`を呼ぶため、Keystone SBIは同じM-mode entryで二重sampleに
なる。本監査ではprivate enclave trap vectorにもsampleを追加した。

`ctr_snapshot_take()`の内部条件はさらに重要である。

```c
cur_satp = csr_read(CSR_SATP);
w = is_enclave ? NULL : watch_lookup(cur_satp);
need_full = is_enclave || (w && !w->frozen) || alert_flags;

if (!need_full) {
    csr_write(CSR_SCTRSTATUS, 0);
    return;
}
```

つまりM-modeへ入っても、現在の`satp`がwatch対象でなければ、そのCTR windowは
保存せず消去する。TVM以前は「watch対象Aを実行後、S-modeだけでBへ切替え、
Bの状態でM-mode trap」という操作により、Aを含むwindow全体を破棄できた。
Bもwatch対象ならA+BをBへ誤帰属できた。

## 3. Finding A: per-process attribution

### 3.1 TVM以前の反例

次の実行はコード上可能だった。

1. `satp=A`でU-mode branchをCTRへ記録。
2. delegated U ECALL/interrupt/page faultでS-modeへ遷移。M-mode hookなし。
3. Linux schedulerまたは悪意あるS-modeが`csrw satp,B`。M-mode hookなし。
4. `satp=B`でU-mode branchを同じper-hart CTRへ追記。
5. S-mode ECALLまたはMTIPでM-modeへ入る。
6. `ctr_snapshot_take()`がA+Bのentryを読み、frame全体へ現在値`B`を付ける。

`ctr_snapshot`にentryごとのaddress-space IDはなく、frameに`uint64_t satp`が
1個あるだけなので、事後に分離する情報は存在しない。

`tools/cfa-audit/attribution_poc.py`はこの状態遷移を実行可能な最小モデルにした。
hardware CTRそのもののemulatorではないが、実装が利用している情報だけでは
A/Bを識別不能であることを再現する。

### 3.2 本監査で追加した部分修正

- `sm/src/thread.c`: `mstatus.TVM=1`
- `opensbi-keystone-ctr-tvm-emulation.patch`: OpenSBIがinstructionを取得・decodeした
  後にSM hookを呼ぶ
- `sm/src/ctr_snapshot.c::ctr_tvm_emulate()`:
  - 6種類の`SATP` CSR instructionをM-modeでemulate
  - `SFENCE.VMA`をM-modeでemulate
  - trap entry snapshot完了後にだけ新しい`satp`を書く
- `CTR_ALERT_TVM_DRIFT`: TVMがclearなら署名対象frameへalert

RISC-V privileged architecture上、TVM=1ではS-modeの`satp` read/writeと
`SFENCE.VMA`/`SINVAL.VMA`がillegal-instruction trapになる。本実装はLinuxが使う
`SATP` CSR accessと`SFENCE.VMA`をemulateする。Svinvalを使うOS向けの
`SINVAL.VMA` emulationは未実装であり、互換性上の残課題である。
仕様根拠は[RISC-V Machine-Level ISA, mstatus.TVM](https://docs.riscv.org/reference/isa/priv/machine.html)
を参照。

この変更により、異なる`SATP`値を跨ぐwindowについては次が成立する。

```text
U(A) branches
  -> S-mode csrw satp,B
  -> TVM illegal trap
  -> snapshot(tag=A), CTR reset
  -> M-mode writes satp=B
  -> U(B) branches
```

### 3.3 TVM後も「malicious-OS-safe process identity」ではない理由

1. **同一root page tableの内容をOSが変更できる。** PTE write自体はTVM trapに
   ならない。OSは同じ`satp.PPN`の下で別のcode/data mappingを実行できる。
2. **PPNの再利用を検出しない。** watch lookupとverifierはmode/ASIDを捨て、
   下位44-bit PPNだけを比較する。generation/epochがない。
3. **target指定がOS由来。** driverが`pid -> mm->pgd -> satp`を計算し、hostが
   enclaveへ渡す。悪意あるOSに対するtrusted bindingではない。
4. **watch/freezeをS-modeが直接操作できる。** `SBI_SM_CTR_WATCH_REGISTER=2010`と
   `SBI_SM_CTR_SNAPSHOT_FREEZE=2011`はhost FIDである。S-modeはtarget watchを
   別PPNでevictでき、任意時点でfreezeできる。
5. **multi-hart metadataがない。** hardware CTRはper-hartだが、`s_ring`,
   `s_head`, `s_watch`は全hart共有・無ロックで、frameにhart IDもない。
   同時trapはdata raceになる。
6. **code measurementがcaptureとatomicでない。** `sm_measure_code()`はreport
   署名時にOS管理page tableと通常DRAM上のcode pageを読む。悪意あるOSは別hart、
   kernel direct map、または測定前後のPTE変更により、CTR capture時のmapping/codeと
   測定時のbytesを一致させないTOCTOUを作れる。

### 3.4 修正方式の比較

| 方式 | 効果 | 必要条件/限界 |
|---|---|---|
| `mstatus.TVM`仲介 | 異なる`satp`間で必ずCTRを分割 | 全SATP/SFENCE/SINVAL decodeが必要。context-switchごとにM trap。PTE内容のidentityは保護しない |
| M-mode trusted address-space ID | PPN再利用、ASID偽装を避けられる | M-modeがgenerationを採番し、page-table measurement/lifetimeと結び、frameへID+hart+sequenceを載せる必要がある。OS申告IDだけでは無効 |
| context-switch境界でCTR分割 | 性能上は最も直接的 | malicious OSを含めるならTVM/hardware trap等で強制する必要がある。Linux hookだけでは不可 |
| OSを信頼する | 現行watch/freeze/pid経路を維持できる | claimを「root userspace attacker、cooperative kernel」まで弱める必要がある |

悪意あるOSを維持する推奨設計は、TVMを土台に次を追加することである。

1. monitor enclave/verifier challengeが、SMにwatch epochを直接作成する。
2. SMが`address_space_generation`を採番し、測定済みpage-table rootと結び付ける。
3. 各hartで単調な`frame_seq`、`entry_seq`、`hart_id`、overflow countを保持する。
4. register/freezeはhost FIDから除外し、認証済みmonitor sessionだけに許可する。
5. page tableをOSが変更可能なままにするなら、再entry時のmeasurementまたは
   page-table write mediationが必要である。

## 4. Finding B: frame境界によるRET回避

### 4.1 監査時点の反例

`cfg_check.cpp::check_one_frame()`は各frameで新しい`shadow` vectorを作り、
`CTR_TYPE_RETURN`時に`shadow.empty()`なら何も検査せず`break`していた。
さらにexception/interrupt/trap-returnで`shadow.clear()`していた。

従って次の2 entryだけで旧checkerは`entries_checked=2`,
`violations=0`, `VALID`になった。

```text
frame 0: legitimate DIRECT_CALL main -> handle
frame 1: poisoned RETURN handle -> rop_step
```

悪意あるS-modeはCALL後にS-modeへ入った後、任意のSBI ECALLでM-mode snapshotを
発生させられる。さらにhost用freeze SBIも任意に呼べるため、境界操作能力はある。
通常系で境界が当たらないことは安全性の根拠にならない。

### 4.2 本監査のfail-closed修正

- 空shadow stack上のRET数を`unverifiable_returns`へ記録
- CFG違反がなければ最終verdictを`INCONCLUSIVE`
- exception/interruptによるreset後のRETも同じ扱い
- `entries_checked`は従来どおり増えるため、checked件数を満たしても回避できない
- default Trace Contractを`max_dropped=0`,
  `reject_ring_saturated=true`へ変更
- preserve windowがK frameで満杯なら、総sequenceがなくoverwriteを否定できない
  ためdefaultで`INCONCLUSIVE`
- CTR tamper alert時のverifier exit statusをnon-zero化

追加した回帰caseは次である。

- `boundary-split poisoned return` -> `INCONCLUSIVE`
- `exception-reset poisoned return` -> `INCONCLUSIVE`
- 既存の同一frame ROP chain -> `INVALID`
- 正規call/return -> `VALID`

### 4.3 残る完全性問題

1. capture frameに総sequence/overflow countがない。
2. `ring_count`はKで飽和し、K frameとK+n frameを区別できない。
3. empty frameは保存しないため、保存frame列だけでは全sample境界を再構成できない。
4. snapshotは最大64 entry、reportは30 entryしか運ばない。
5. `depth`は64にcapされた値で、実際の`wrptr > 64`分のloss数を表さない。
6. nonceはcapture開始時ではなく、過去frameをreportへ詰めて署名するときに付く。
   OSはbenign frameを先にfreezeし、後から届いたfresh nonceと一緒に署名させられる。
7. freeze自体を悪意あるS-modeが呼べる。

なお監査中、hostが64文字のnonce hexをそのままASCIIとしてeappへ渡し、verifierは
hex decodeした32 byteと比較していた不整合も修正した。これはnonce比較を動作させる
修正であり、capture epochへのbinding不足を解決するものではない。

### 4.4 verifier trust policyの追加不備

standalone verifierは従来、`--expect-nonce`, `--expect-code-hash`,
`--sm-allowlist`, `--enclave-allowlist`を省略してもCFG結果だけで
`TRACE VALID`を返せた。またvendor certificate側の`Evidence::ok()`は、
コメントと異なり`nonce_checked`と`meas_checked`を条件に含めていなかった。

本監査では次をfail-closed化した。

- standalone verifierでCFG attestationを成立させるには4種類のbindingを全て必須化
- vendor certificateはnonce比較実施済み、かつSM/enclave両allowlist検査済みを必須化

vendor certificate経路には、SMが測定したtarget code hashをvendor referenceへ
照合する処理がまだない。従ってこの経路をmalicious-OS-safeな証明書発行に使う
には、standalone verifierと同等の`--expect-code-hash`検査を追加する必要がある。

従って現在の`TRACE VALID`は「送られ、意味的に検証できたedgeがCFGに一致した」
以上を意味しない。challenge期間全体に攻撃がなかったことは保証しない。

## 5. PoC・test結果

### attribution model

```sh
python3 tools/cfa-audit/attribution_poc.py
```

```text
pre-TVM: one frame tagged B contains branches from A and B
with TVM: the satp write splits A and B into separate frames
```

これは実装の情報フローを再現するmodel testであり、実hardware上のmalicious
S-mode payloadではない。後者は未作成である。

### CFG regression

```sh
/tmp/monitor-cfg-test \
  --cfg build-generic64/buildroot.build/build/keystone-examples-*/untrusted-rop/vuln-server.cfg.json \
  --binary build-generic64/buildroot.build/build/keystone-examples-*/untrusted-rop/vuln-server
```

結果:

```text
boundary-split poisoned return : INCONCLUSIVE [PASS]
exception-reset poisoned return: INCONCLUSIVE [PASS]
ROP chain                      : INVALID      [PASS]
legal call/return              : VALID        [PASS]
self-test                      : PASSED (0 failures)
```

### build/boot

- `keystone-sm-rebuild`: success
- OpenSBI 1.1 patch適用・build: success
- QEMU (`sstc=false`, TVM仲介版firmware): Linux 6.14.11がlogin promptまでboot

## 6. 現実に合わせたclaim修正文案

悪意あるOSを脅威モデルに残す場合:

> SMはCTR CSRをS-modeから隔離し、TVMにより異なるSATP値の間でCTR windowを
> 分割する。署名frame内で観測され、call contextを含めて意味的に検証可能な
> branchについてCFG違反を検出する。一方、現在のprototypeはtrusted process
> identity、page-table generation、認証済みcapture epoch、multi-hart sequence、
> host非依存のwatch/freezeを実装していないため、悪意あるOSに対して実行期間
> 全体のcontrol-flow integrityをattestするものではない。不完全なtraceは
> INCONCLUSIVEであり、正常を意味しない。

現行orchestrationを維持する場合:

> 脅威モデルはuntrusted userspace/root processを含むが、Linux kernel、
> pid-to-satp解決、watch登録、freeze timing、page-table lifetimeは信頼する。
> この前提下で、SM保護CTRから取得した限定window内のCFG整合性を検証する。

後者でなければ、現在の「kernel rootでもCTRを止められず、per-process traceを
完全に再構成できる」「TRACE VALIDなら攻撃がなかった」という主張は削除する
必要がある。
