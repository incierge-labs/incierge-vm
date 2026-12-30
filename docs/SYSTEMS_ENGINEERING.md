# incierge-vm｜システム工学・Agentic-Native 運用設計と `incierge` 本体資産の転用規約

本書は [DEFINITION_OF_DONE.md](DEFINITION_OF_DONE.md)（全28必須条件）および [FOUNDATION_MODELS.md](FOUNDATION_MODELS.md)（9共通基底モデル）を、**システム工学（Systems Engineering）** と **Agentic-Native 設計** に基づいて体系的・構造的に実装・運用するための技術正本である。

---

## 1. `incierge` / `incierge-oss` 本体資産の読み取り専用参照と構造転用

M1 実験機上の読み取り専用ミラー（`~/ref/incierge-ro` および `~/ref/incierge-oss-ro`、`chmod -R a-w` 封印済）から、52,322 ラン・200 スプリント超で実証済みの以下の Rust / 暗号 / 状態管理コンポーネントを積極的に移植・統合する（外部プロジェクト固有パスや旧フック依存は持ち込まず、純粋な汎用 Rust 機構として統合する）。

| 転用元（`~/ref/incierge-ro` / `incierge-oss-ro`） | 移植先（`incierge-vm`） | 転用する実証済み技術要素 | 対応 DoD |
| :--- | :--- | :--- | :--- |
| `crates/incierge-kernel/src/identity.rs` | `ivm-proto` / `ivm-server` | OS カーネル `getsockopt(LOCAL_PEERCRED / LOCAL_PEERPID / LOCAL_PEERTOKEN)` による 32-byte `audit_token_t`（`pidversion` PID再利用耐性）検証、および機械可読な拒絶契約 `ActionableRefusal` | `S01`, `M04`, Identity / Authority Model |
| `crates/incierge-kernel/src/ledger.rs` & `docs/foundation_rebuild/SPEC.md` §2–§3 | `ivm-proto` / `ivm-server` | **Cold Audit Log（`.jsonl` ハッシュ鎖）＋ Hot State Spine（SQLite `PRAGMA query_only` 索引・`latest-per-key`・consumer cursor）**、および `snapshot carry-forward` ローテーションと `Unmeasurable` fail-closed 原則 | `S02`, `M05`, State / Failure Model |
| `crates/incierge-kernel/src/capacity.rs` & `dispatch_rank.rs` | `ivm-server` / `ivm-lifecycle` | ホスト実測 RAM/CPU に基づく Terrain-First Admission Control、並行実行時の消費見込み事前予約（Upfront Budget Reservation）、マルチベンダー（Claude / Codex / AGY / Local LLM）クォータ窓ルーティング | `S03`, `M01`, `M02` |
| `crates/incierge-kernel/src/state_machine.rs` & `done_gate.rs` | `ivm-devices` / `ivm-server` | `WorkId × Epoch × AttemptId` 状態機械、異種モデル監督選出（`select_cross_model_supervisor`）、`ArtifactDigest` 固定による差し替え防止、4値判定（`PASS / FAIL / UNMEASURABLE / 未実施`） | `D04`, `D05`, `L0-1..L0-5` |
| `crates/incierge-kernel/src/bus_protocol.rs` | `ivm-server` | 構造化 Event Bus・スレッド相関・TTL/期限付きイベント配送と `kqueue`/ソケット駆動の起床（ポーリング廃止） | `S01`, `S05` |
| `~/ref/incierge-oss-ro`（PQC Hybrid & WAG / MCP / `--schema`） | `ivm-proto` / `ivm-server` | `Ed25519 + ML-DSA` ハイブリッド署名検証プリミティブ、RFC 7523/7638 準拠 `WAG` 権限トークン、自己記述 `--schema`・MCP サーバーインターフェース | `S01`, `D02`, Agentic-Native 運用 |

---

## 2. システム工学（Systems Engineering）の適用原則

### 2.1 V-Model と機械可読トレーサビリティ行列（Requirements Traceability Matrix: RTM）
`state/traceability_matrix.json` にて、全 28 必須要件（`S01〜S06`, `M01〜M05`, `V01〜V06`, `D01〜D05`, `G01〜G06`）および第0層不変条件（`L0-1〜L0-5`）のすべてに対し、以下4点の双方向リンクを機械検証する。
1. **Requirement ID**（要件定義）
2. **Design & Implementation Symbol**（実装クレート・モジュール・関数）
3. **Positive Verification Test**（正常系で正しい成果が一度だけ確定する試験）
4. **Falsification / Hazard Negative Control**（違反・破損・旧世代・検証器停止を確実に拒絶／保留する反証試験）

リンク欠落またはテスト未実行が1件でも存在する場合は完了判定を `UNMEASURABLE` または `FAIL` とし、人間やLLMの主観で完了扱いすることを構造的に禁止する。

### 2.2 STAMP / STPA（制御構造と危険制御行動 UCA の封じ込め）
コンポーネント単体の故障だけでなく、「制御主体（Management VM や Agent）が古い世界観（Process Model Drift）に基づいて出す危険な制御命令（Unsafe Control Actions: UCA）」を境界ごとに4分類で封じ込める。

| STPA UCA 分類 | `incierge-vm` における具体事象 | 構造的封じ込め機構 |
| :--- | :--- | :--- |
| **UCA-1: 必要な制御が出ない** | Agent 無限ループ、検証器ハング、停止命令未達 | ハイパーバイザタイマー強制 VMExit（`hv_vcpus_exit`）、Lease 期限切れ自動回収、Host Supervisor 直結 Kill Switch（`S05`） |
| **UCA-2: 危険な制御が出る** | 予算超過、可逆グラントでの不可逆操作、他プロセス/カーネル領域アクセス | 実行前予約検査（`S03`）、`L0-2` 可逆性不変ゲート、Lv.5 ARM64 MMU EL0/EL1 ページ保護（`G02`） |
| **UCA-3: 順序・タイミング逸脱（早すぎ／遅すぎ／逆順）** | 旧世代（Epoch 2）Snapshot 復元後の遅延提出、棄却証跡 `fsync` 前の作業層破棄 | 単調増加 `Epoch` Fencing（`M04`, `V06`, `D03`）、`fsync(台帳) -> 作業層破棄` 状態機械順序強制 |
| **UCA-4: 制御の継続過多／早期終了** | 外部書き込み直後の通信断による重複再送、停止指示後の旧 Snapshot 復元による勝手な再開 | 外部実績照合＋重複排除不在時の自動再送禁止・保留（§4）、ホスト側停止フラグの再照合強制（`S05`） |

### 2.3 明示的状態遷移表と Property-Based 状態不変量検証
暗黙のフラグ分岐を排し、VM・タスク・グラントの状態遷移を明示的な遷移表（`TRANSITIONS`）として実装する。1,000 回以上のランダム遷移・クラッシュ注入列（Property-Based State Machine Testing）に対し、次の保存則が常に成り立つことを機械検証する。
* **予算保存則**: `∀ grant: spent + reserved <= cost_cap_micro_usd`（Snapshot 復元を何回挟んでも単調非減少）
* **世代単調則**: `accepted_artifact.epoch == current_epoch` かつ同一 `(work_id, epoch)` の確定は高々 1 回
* **判定閉鎖則**: 検証器停止・証跡破損・台帳読取不能からの `PASS` 遷移は到達不能（常に `UNMEASURABLE` 保留）

---

## 3. Agentic-Native 運用アーキテクチャ（人間にもエージェントにも透明な自律運用面）

`incierge-vm` 自体を AI エージェントおよび上位の `incierge` がマニュアル無し・正規表現パース無しで直接操縦・監査できるよう、以下の 4 インターフェースを標準装備する。

1. **規格非依存コア ＋ 12基本操作 ABI ＋ 差し替え可能なプロトコルアダプタ（MCP / A2A / 将来規格）**：
   MCP や A2A 等の特定プロトコル文法（JSON-RPC / HTTP スキーマ）は数年単位で変遷するため、**Lv.2〜Lv.5（Lifecycle・VMM・仮想デバイス・独自Guest OS）の内部設計には一切焼き込まない**。
   * **Lv.4 規格中立フレーム**：ゲスト↔VMM 間リングバッファは `(epoch_id, execution_id, call_seq, capability_id, reversibility, intent_op, payload_bytes)` のバイナリ契約のみを流し、内部基本操作は普遍的な 12 種（`Discover / Invoke / Delegate / Authorize / Observe / Suspend / Resume / Cancel / Submit / Verify / Commit / Reconcile`）に固定する。
   * **可逆／不可逆の二段階調停（Fork / Rewind 連動）**：`Read / Idempotent` 操作は並列 `vm_fork` ブランチから実行・`VirtioTap` 記録を許可（`vm_rewind` 時はキャッシュ再生または再取得）する一方、`Irreversible Side-Effect`（外部書込・決済・外部確定通知）は未確定 Fork ブランチからの直接発火を遮断して Outbox 保留とし、`Done Gate` 通過で単一 `Epoch` が確定した瞬間のみホスト側が一度だけ外部発火する。
   * **Lv.1 `ProtocolAdapter` と待機 VM 代理着信（Wake-on-Event）**：MCP / A2A / 将来規格への翻訳および秘密鍵注入はすべて Lv.1 アダプタで終端する。外部応答待ちの VM はメモリ回収（Suspend）状態で待機させ、Lv.1 が A2A 完了通知（内部では未検証の `Artifact Received` として受領）やイベントを着信した瞬間に対象 VM を高速 Resume する。あわせて `ivm --schema` で全操作契約を自己記述出力する。
2. **Actionable Refusal（行動可能な構造化拒絶）**：
   人間向けの曖昧なエラー文字列ではなく、`{refusal_code, current_epoch, remaining_budget_micro_usd, failed_invariant, allowed_next_actions}` を返し、呼び出し側エージェントが「待機」「別モデル切替」「スコープ縮小」「人間判断保留」を一意に選択できるようにする。
3. **イベント駆動の観測・代謝スパイン（Zero-Polling Observability & Metabolism）**：
   `Cold JSONL`（改ざん検知ハッシュ鎖＋署名証跡）と `Hot SQLite`（ミリ秒クエリ可能な状態ビュー）を分離し、`p50 / p95` 起動・分岐・復元レイテンシ、待機中回収メモリ量、障害クラス別カウント、RTM 充足率を単一コマンド（`ivm status --json` / `ivm doctor --json`）で常時出力する。
4. **決定論的 Reconciliation（自己修復起動）**：
   デーモンやホストがどの瞬間に強制終了・再起動しても、起動時の `reconcile()` が実在プロセス／VM・APFS Snapshot・リース期限・正準台帳を照合し、孤立資源の回収と整合状態からの再開を人手介入 0 回で完了する（`M05`, `S04`, `S06`）。
5. **マルチモーダル対応バイナリ参照契約（`incierge` 文字列前提の反省を反映した `TypedBlobRef` 原則）**：
   入出力・証跡・成果物を UTF-8 文字列（`String`）や JSON インライン配列前提で設計すると、画像・動画・音声・UI キャプチャ・センサーストリームを扱う段階で全面改修が発生する。そのため以下3原則を全層で徹底する：
   * **① 文字列前提の排除**：内部フレーム・標準出力キャプチャ・証跡ペイロードはすべて非 UTF-8 許容のバイト列（`&[u8]`）を基底とする（[intent.rs](../crates/ivm-proto/src/intent.rs)・[artifacts.rs](../crates/ivm-server/src/artifacts.rs) で実装済）。
   * **② 制御路と大容量メディア実体の分離（`TypedBlobRef`）**：台帳（JSONL/SQLite）・RPC・Lv.4 制御リングには生メディア本体を流さず、`TypedBlobRef { sha256, size_bytes, media_type }`（`image/*`, `video/*`, `audio/*`, `application/octet-stream` 等）の参照ディスクリプタのみを流し、大容量バイナリ実体は Content-Addressed Store（CAS）または共有メモリページ／CoW ファイル経由でゼロコピー授受する。
   * **③ 未検査バイナリ外部送信の Fail-Closed 統治**：テキスト用の文字列シークレット検査だけでは画像・音声・動画内への秘密焼き込みを見落とすため、外部 Egress ゲートでは許可された `media_type` と対応検査器（または明示スコープ）が無いバイナリ送信をデフォルト遮断する。
6. **耐量子ハイブリッド署名 × Apple Silicon 物理 Secure Enclave 封印による不可分データ単位 `ExperienceAtom`（PQC `ML-DSA-65 + Ed25519` × `HardwareSigner`）**：
   エージェントが経験を蓄積・再利用・将来学習するための**不可分の基本データ単位（`ExperienceAtom`）**は、後から遡って改ざん防止を付与することができないため、最初から以下の6要素を1パックにして暗号学的に封印する（基礎層として `M14` で確定し、下流の Parquet/Arrow 変換や SFT/DPO/RLVR モデル製造パイプラインは Post-M18 拡張層として分離する）。
   * **① 不可分データ単位 `ExperienceAtom` の構造**：
     `{ experience_id (SHA-256), parent_id, purpose_id, state: { before_digest, after_digest, delta_digest }, decision: { intent_op, assumptions_digest, policy_version }, execution: { agent_id, branch_id, epoch, duration_us, cost_micro_usd }, verification: { verdict (Pass|Fail|Unmeasurable), oracle_digest, evidence_digest, reason }, reuse: { eligible, scope, invalidation_conditions } }`。成功だけでなく**失敗・判定不能も「反証済みの失敗知識」として同一形式で署名保存**し、CoW 差分（`delta_digest`）と `TypedBlobRef` CAS 実体をハッシュ束縛する。
   * **② 耐量子ハイブリッド署名（`ml-dsa-65+ed25519`、NIST FIPS 204 準拠）**：各 `ExperienceAtom`（台帳・証跡・`Done Gate` レシート）は `Ed25519` と **NIST FIPS 204 `ML-DSA-65`** の二重ハイブリッド署名で封印し、両方とも検証成功しない限り Fail-Closed で拒絶する（`~/ref/incierge-oss-ro` の NIST FIPS 204 ベクタで検証）。1ビットでも状態ハッシュ・前提条件・合否判定が書き換えられれば再利用も学習投入も即遮断される。
   * **③ 物理 Secure Enclave 封印（`HardwareSigner` トレイト）**：平文 `signing.key` を廃止し、M1 実機の物理 TEE コプロセッサである **Secure Enclave（`CryptoKit.SecureEnclave` P-256 非抽出ハードウェア鍵）** で鍵束のハードウェア封印および連署を行う。将来の他基盤向けには空モックを作らず `HardwareSigner` トレイト境界のみを置く。
7. **VM 内部（Lv.2〜Lv.5）からの HTTP / JSON / テキスト CLI 前提の排除（削除原則）**：
   新たな通信層を二重に増やすのではなく、**Lv.2〜Lv.5 内部に HTTP / REST / JSON パーサや人間向け CLI テキスト前提を持ち込まない** ことでコードを簡素化する。VM 内部と仮想デバイス境界はすべて `M11` で確立済みの 32-byte `IVMI` 固定バイナリフレーム・CPU レジスタ（`HVC` / `SVC`）・共有メモリリング・`TypedBlobRef` ハッシュのみで駆動し、JSON-RPC / MCP / A2A は既存の Lv.1 外周アダプタのみに閉じ込める。

---

## 4. `incierge` オラクル機構と `incierge-vm` の結合（Hardware-Backed Oracle Engine）

`~/ref/incierge-ro`（`core/workflow/oracles/*`, `core/workflow/oracle_ladder.py`, `core/models/oracle_layers.py`, `existence_claim_evidence_gate.py`）および `~/ref/incierge-oss-ro`（`src/incierge/oracles.py`）で実証済みの LLM 不要オラクル群を、仮想ハードウェア境界と結合して以下の 4 機構として実装する。

1. **Hardware Ground-Truth Claim Oracle（物理実行証跡と自己申告の照合）**：
   エージェントの完了報告（「テスト実行済」「ファイル修正済」）をゲスト内の自己申告ログで信じず、Lv.4 `VirtioTap` / Lv.5 Guest Kernel がゲスト外へ直送した実行バイナリダイジェスト・システムコール・終了コードのハッシュ鎖と機械照合する（虚偽完了報告・空実行の物理排除）。
2. **`vm_fork` メタモルフィック／差分検収オラクル（System-Wide Metamorphic & Differential Oracle）**：
   従来の関数単位オラクル（`determinism`, `idempotence`, `order_invariance`, `roundtrip`, `conservation`, `metamorphic`）を、マイクロ秒単位の `vm_fork` によって **OS・DB・プロセス丸ごとのシステム状態** へ拡張する。`Done Gate`（`D04`）提出時にチェックポイントから複数分岐を瞬時に生成し、入力順序摂動・境界値・時刻/通信摂動を並列注入して全分岐で保存則・不変条件が維持されることを検収条件とする。
3. **Frozen Base-Oracle Verifier VM（オラクル弱体化のハードウェア遮断）**：
   "A patch cannot weaken the oracle that judges it" を物理強制するため、正準オラクル定義と検証ハーネスは作業 VM から書換不能な独立 Verifier VM 側の Read-Only メモリ／ディスクから供給し、作業 VM からは実装差分のみを受け取って L1（構造）と L2（ドメイン・物理制約 witness）を分離判定する。
4. **VM 自身の保存則オラクル（Self-Verification Oracles）**：
   `incierge-vm` 自体に対しても、任意の `Fork -> Spend -> Revoke -> Rewind -> Replay` 操作列に対する予算・世代保存則オラクル（`conservation`）と、双子分岐 VM のビット完全一致を検証する決定論オラクル（`determinism`、`V06` 決定試験）を常時適用する。

---

## 5. CVP（Cyber Verification Program）防御視点のハイパーバイザ・カーネル耐久検証（最終検証ステージ）

M1 実験機上の `claude`（Anthropic CVP）および `codex`（OpenAI Trusted Access / CVP）の双方に、`cargo-fuzz`（`libFuzzer` + AddressSanitizer）および `cargo +nightly miri`（未定義動作・ポインタ provenance 検証）を組み合わせ、最終検証ステージ（`M18`）として自己所有コードに対する **防御視点（Defensive Resilience & Boundary Hardening）の徹底耐久検証** を実施する。

1. **仮想デバイス・共有メモリ境界の Double-Fetch（TOCTOU）排除監査**：
   ゲスト vCPU とホスト VMM が共有するリングバッファ／ディスクリプタ（`VirtioTap`, `VirtioWag`, `Done Gate` 等）において、ホスト側パーサが検証後に共有メモリを再読込する Double-Fetch 競合が存在しないこと（必ず `volatile` 一括コピー後にホスト専用バッファ上でパース・検証すること）を異種モデル二重監査＋並行書換ストレステストで実証する。
2. **ARM64 VMExit / Syndrome（`ESR_EL2`）全ビット空間・境界横断スイープ**：
   `EC_DABORT_LOWER` 等における `ISV=0`、64-bit レジスタ幅と `SAS` アクセス幅の不一致、`SRT=31`（`XZR`）、ページ境界および MMIO 領域境界を跨ぐ非アラインアクセス、未定義 `HVC` 即値に対して、ホスト VMM がパニック・未定義動作・メモリ破壊を一切起こさず決定論的に拒絶・隔離することを検証する。
3. **Coverage-Guided Fuzzing（`cargo-fuzz` / libFuzzer + ASan）**：
   * MMIO レジスタ読み書き列および共有リングバッファへの不正フレーム／境界外オフセット注入ファジング
   * Lv.3 / Lv.5 の ELF / カーネルイメージ／FDT パーサおよび IPC フレームデコーダに対する構造化ファジング
   * `WAG` 権限トークン・JSON-RPC 制御フレーム・秘密情報多重エンコード検知器に対する連続ファジング
4. **`Miri` による `unsafe` メモリ・ポインタ不変量検証（`cargo +nightly miri`）**：
   純 Rust で分離されたリングバッファ演算、ページテーブル／物理フレームアロケータ、整数オーバーフロー境界、アライメント計算に対して `Miri`（Stacked/Tree Borrows）を実行し、未定義動作（UB）・境界外参照・データ競合がゼロであることを確認する。
5. **10,000 サイクル耐久・100 障害シナリオ統合レジリエンス試験**：
   [DEFINITION_OF_DONE.md](DEFINITION_OF_DONE.md) §5 の 10,000 回生成破棄・1,000 回 Snapshot/Restore・100 シナリオ以上の障害注入と上記 CVP 防御テストを統合し、メモリリーク・FD リーク・孤立プロセス・ホスト異常終了・秘密漏洩・証跡改ざん成功がすべて `0` であることを最終合格ゲートとする。

---

## 6. 「思考単位としてのVM」と過去の再利用／非再利用の構造的運用（`ReusePolicy` & A〜D 統合設計）

`incierge` の最上位目的（定常的な人間介入ゼロでの自己検証・自己修正継続）に合わせ、過去の再利用を「常に使う暗黙キャッシュ」にはしない。**「意図的に一切再利用しない Clean-Room 実行（`NoReuse`）」と「採算と前提有効性が証明されたときだけ発動する構造的再利用（`SelectiveReuse: A〜D`）」を明示的な統治ポリシー（`ReusePolicy`）として選択・併用** する。

0. **`ReusePolicy`（再利用する／しないの体系的切替規則と Semantic Gap 接続）**：
   * **`NoReuse (CleanRoom)` 強制領域**：① `Verifier VM`（`Done Gate` 独立検収：キャッシュ汚染や古い成功結果の持ち込みを物理遮断）、② 過去経緯への局所最適バイアスを断ち切る白紙仮説ブランチ（並列 Fork の一部に意図的に混在可能）、③ 再利用結果とゼロ再実行結果の一致を抜き打ち監査する **Canary 反証（`Invalid Reuse Rate` 実測）**。
   * **`CostGatedReuse`（採算不等式＋前提有効性ゲート）**：VMM 単体は計算の意味を知らない（Semantic Gap）ため、`incierge` State Spine が保持する目的・前提条件・外部依存バージョンと照合し、① 全依存が有効なら **再利用（`Reuse`）**、② 一部失効なら **部分再計算（`PartialRecompute`）**、③ 前提失効・不明または再利用コスト不等式（`検索 + 依存検証 + 復元 + 記録按分 >= 再実行コスト`）となる軽処理では自動的に **再利用しない完全再実行（`FullRecompute / NoReuse`）** を選択する。

1. **過去の再利用の 4 段階（A〜D）と Hot / Warm / Cold 3階層保持ポリシー**：
   * **A. 過去の作業工程の再利用（VM Prefix Caching / Warm Ancestor Tree）**：
     `(repo_tree_digest, lockfile_digest, setup_recipe_digest)` で段階別の中間状態（依存解決済・コンパイラ/型展開済・初期解析完了済）を共通祖先 `VmCheckpoint` として保持し、新規タスク到着時に最長一致する祖先から数十 µs〜数 ms で `vm_fork` して初期構築を丸ごと省略する。
   * **B. 過去の試行錯誤・経緯の再利用（Cross-Model Provenance & Executable Falsification Oracles）**：
     100 回の試行のうち採用された 1 回だけでなく、残りの失敗・部分成功・条件付き保留（`undecidable`）の分岐連鎖を台帳と `vm_checkpoint_hash` で双方向リンクし、モデル（Claude / Codex / Local LLM）や VM の寿命から独立して継承する。①前提（`condition_layer`）変化時に過去の保留チェックポイントから別未来へ直接再分岐し、②過去に実際に踏んだ競合・境界違反の直前凍結 VM 群を「実行可能な回帰反証オラクル」として新パッチ検証に再利用する。
   * **C. 過去の計算そのものの再利用（Hermetic Read-Set Memoization & Incremental Delta Execution）**：
     Lv.4 / Lv.5 が観測した実読取集合（`read_set_digest × binary_digest × argv_env_digest`）をキーとする決定論的計算メモ化テーブルを持ち、入力と依存条件が未変更の純粋計算（ビルド・静的解析・単体検証等）は VM 再実行自体を省略して検証済み出力差分（Write-Set CoW + `ExitReceipt`）を O(1) 適用し、変化した差分サブグラフのみを計算する。
   * **D. 過去の経験による VM 自体の適応と 4階層ルール優先度（Telemetry-Driven Adaptive VM & Local Rule Precedence）**：
     中央単一障害点の Rule Engine を作らず各層で局所執行しつつ、ルール競合時は **`① L0 不変制約（権限・隔離・予算上限・停止権：自動変更不可） > ② 運用規則（起動・停止・再試行・復旧：許可範囲内） > ③ 適応規則（再利用・配置・資源配分・Fail-Fast 検証順序：効果低下または前提失効時に自動失効・初期化） > ④ 実験規則（隔離 Fork ブランチ内のみ有効）`** の優先順位で決定論的に解決する。
   * **Hot / Warm / Cold 3階層保持と GC**：容量肥大化を防ぐため、①**Hot（RAM CoW）**：進行中の並列探索枝、②**Warm（SSD APFS CoW＋圧縮メモリ）**：共通祖先（A）・前提依存の保留枝と失敗再現オラクル（B）、③**Cold（VM状態は破棄し台帳の判断連鎖・計算索引のみ永久保持）**：単純エラーや完全反証済みの枝、の3階層で自動昇格・剪定（GC）する。
2. **削除・共通化・変更差分のみに徹する 4 つの低レイヤー実装原則**：
   * **XNU 2層ゼロコピー CoW 共有（マルチプロセス並列 VMM ワーカープール）**：macOS `Hypervisor.framework` の「1プロセス 1 `hv_vm_create`」および `fork(2)` 非継承制約に対し、①**Hot 並列探索**は `mach_make_memory_entry_64` でゲスト RAM を Mach メモリポート化して各ワーカープロセスへ配布し `mach_vm_remap(..., copy=TRUE)` → `hv_vm_map` でゼロコピー CoW 共有、②**Warm 長期再利用**は APFS スナップショットファイルを `mmap(..., MAP_PRIVATE)` でデマンドページング（触ったページのみ読込）して即再開する。
   * **第1命令実行前の世代分離ハンドシェイク（`VMGenID` 相当ナノ秒注入）**：Hot/Warm 問わず分岐・復元した瞬間、ゲストが最初の 1 命令を実行する前に VMM が固定共有領域／Lv.4 レジスタ上の `(epoch_id, branch_execution_id, 256-bit hardware RNG seed, reuse_policy)` を強制上書きし、クローン間の乱数・要求ID衝突を根絶する。
   * **Dirty-Page 比例 `vm_rewind` と多世代チェーン平坦化（Chain Compaction）**：Stage-2 書込保護トラップ／Dirty Page 追跡により変更ページのみを差し戻すとともに、過去の経緯を何世代も引き継いだ際に差分チェーン深さ（Chain Depth）で参照が劣化しないよう定期平坦化（Compaction）を行う。
   * **台帳の WAL Group Commit（一括ハッシュ鎖 `fsync`）**：高並列 Fork ブランチからの同時課金・証跡確定を単一ライターで束ね、1 回の物理 `fsync` で複数レコードのハッシュ鎖を原子的に確定して SSD 同期ボトルネックを解消する。
3. **多変数スケーリング＆再利用の正味有効性 6 指標（`M18` 拡張評価）**：
   * スケーリング軸：**① Fork 直後の初回書込 CoW Page Fault 遅延**、**② 世代深さ `1 → 8 → 32 → 128` での劣化率・断片化率**、**③ End-to-End 総コスト**（`Guest RAM 16MB〜1GB+ × Fork数 1〜128 × RAM変更率 0%〜100% × ワークロード`、`p50 / p95 / p99 / max`）。
   * 再利用統治 6 指標：**① `State Reuse Rate`（環境再利用率）**、**② `Computation Reuse Rate`（再計算省略率）**、**③ `Repeated Failure Rate`（同一失敗再発率）**、**④ `Invalid Reuse Rate`（Canary `NoReuse` 対照で測る無効結果誤用率＝`0%` 必須）**、**⑤ `Net Cost Savings`（記録・検証・保存コスト控除後の純削減コスト）**、**⑥ `Time to Verified Result`（独立検収完了までの時間短縮率）** を実測し、「同じハード・同じ LLM のまま経験蓄積でシステム全体の仕事効率が向上するか」を定量判定する。

---

## 7. Core の進化可能性と 5 大契約（普遍性・独自拡張・将来更新の両立原則）

Agentic な開発・運用環境では、利用者ごとの Agent が自身の業務・端末・蓄積経験に合わせて Viewer、プロトコル変換、検収基準、再利用戦略を継続的に独自拡張（カスタム）していく。この前提において、以下の 2 原則を設計・検証の基本軸として分離・維持する。

1. **設計と将来更新耐性の検証分離**：
   - **「Core の普遍性と拡張性を設計したこと」** と、**「独自拡張された実運用環境において、その設計が将来のアップデートに実際に耐えられること」** は別々の検証課題として扱う。後者は設計宣言だけで完了とみなさず、旧版データ＋利用者拡張を残した状態からの実機アップグレード・移行・異常時復旧テスト（陽性＋反証対照）によってのみ実証する。
2. **実装の進化許容と契約・保証の維持**：
   - **Core の内部実装は進化してよい。維持すべき対象は Core が提供する「契約」と「保証」である。**
   - たとえば現行の「12 操作」という Intent 数や、「JSONL」という保存形式といった特定の実装表現まで永久に固定する必要はない。操作体系の拡充やバイナリ／列指向／新索引形式への刷新を行っても、以下の **5 つの契約** が守られ検証される限り、利用者は独自拡張と過去の経験資産を失わずに Core を更新できる。

| 契約 | 維持すべき保証内容 | 将来アップデート時の反証可能ゲート |
| :--- | :--- | :--- |
| **1. 実行契約**<br>（Execution Contract） | Agent が操作できる機能とその意味的保証（分岐隔離・非対称復元・冪等確定・エポック排他）。操作数が増えても既存操作の意味と不変条件を暗黙に変えない。 | 旧版クライアント／拡張から発行した操作列が新版 Core 上で同一の意味的結果と拒否条件を返すこと。 |
| **2. データ契約**<br>（Data Contract） | 過去の経験（`ExperienceAtom`）・証跡・成果物の読み取り、暗号学的検証、および保存形式変更時の無欠損移行。保存形式（JSONL 等）自体は進化可能とし、論理的意味と検証可能性を継承する。 | 旧版で封印された台帳・CAS 資産を新版で開いた際、全参照・署名検証・欠損検知が 100% 一致または決定論的に移行されること。 |
| **3. 権限契約**<br>（Authority Contract） | 拡張によって決して越えてはいけない境界（ハードウェア隔離、秘密非保持ゲスト、`WagLedger` 予算上限、独立 `Court` 検収必須、停止権）。いかなる独自拡張も Core の安全境界を緩和できない。 | 権限越境を試みる敵対的拡張プラグイン／カスタム Viewer・Adapter が新版でも 100% 拒否（Fail-Closed）されること。 |
| **4. 拡張契約**<br>（Extension Contract） | Core のソースやバイナリを直接改変することなく、外側から機能（Human/Agent Viewer、外部プロトコル Adapter、利用者固有 `Court` オラクル、再利用選択器）を追加・差し替えできる仕組み。 | 凍結（読み取り専用）された Core バイナリ無改変のまま独立拡張が稼働し、Core 更新後も再接続のみで継続稼働すること。 |
| **5. 更新契約**<br>（Update Contract） | Core 更新時の互換性事前検証、データ／スキーマ移行、および非互換・途中障害発生時の非破壊ロールバック・復旧の仕組み。 | カスタム拡張＋稼働履歴つき環境でのアップグレード途中中断・非互換注入時に、既存台帳と拡張を 1 バイトも壊さず旧版へ復旧できること。 |
