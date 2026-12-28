# incierge-vm｜外部標準・対外比較ベンチマーク計画（Post-M18 Benchmark Campaign）

現在凍結・進行中の本体実装および内部受入試験（`M11〜M18`：[DEFINITION_OF_DONE.md](DEFINITION_OF_DONE.md)）が完走した直後に実施する、**各レイヤー（Lv.1〜Lv.5）および統合実務能力の対外標準ベンチマーク仕様**。

---

## 1. レイヤー別・統合評価マトリクス（全8領域）

| 対象 | 比較対象・標準ベンチマーク | 測定内容 | 実行環境・比較条件メモ |
| :--- | :--- | :--- | :--- |
| **Lv.1 Server** | `k6` / `wrk`（UDS・HTTP ゲートウェイ負荷） | 応答速度（p50/p95/p99）・同時接続スループット・WAL Group Commit 下の台帳確定 RPS | Apple Silicon 実機（M1）上で `ivm-server` に対し高並列 RPC / ProtocolAdapter 負荷を印加 |
| **Lv.2 Lifecycle** | `Firecracker` / `Agent Substrate`（および macOS `Virtualization.framework`） | 起動・Suspend 退避・Resume 復元レイテンシ・ホスト 16GB あたり VM 収容密度 | M1 実機では `Virtualization.framework` と同一ハード直接比較。`Firecracker` は Linux KVM（`/dev/kvm`）環境で同一 ARM64/x86_64 条件比較 |
| **Lv.3 VMM** | `QEMU`（`hvf` / `tcg`）・`crosvm`・`Firecracker` | CPU 演算・メモリ帯域・Stage-2 Page Fault・VMExit 仮想化オーバーヘッド | M1 実機に導入済みの `QEMU 11.2.0 (accel=hvf)` と同一 ARM64 バイナリで直接対決。`crosvm` / `Firecracker` は Linux KVM 上で比較 |
| **Lv.4 Devices** | `fio`（仮想ディスク I/O）・`iperf3`（仮想通信／仲介スループット） | シーケンシャル／ランダム IOPS・帯域幅・Lv.4 統治デバイス（証跡ハッシュ鎖＋権限検査込み）の実効スループット | 汎用 Virtio I/O と `incierge-vm` 統治デバイス経由のオーバーヘッド差分を定量分離 |
| **Lv.5 Guest OS** | `lmbench` / `UnixBench`（および同等の OS プリミティブ計測スイート） | `SVC` システムコール往復・コンテキストスイッチ・プロセス生成・MMU ページフォルト性能 | 同一 `ivm-vmm` 上で「比較用 Linux ARM64 Guest」対「独自 `ivm-guest-kernel`」を横並び実測 |
| **統合環境** | **Terminal-Bench**（Harbor 基盤） | ターミナル上の実務 CLI 課題遂行能力・不良変更の事前ブロック率 | `~/ref/incierge-ro/scripts/harbor_ablation_benchmark.py` の計測系を接続し、Vanilla vs `+incierge-vm` を同一モデルで比較 |
| **開発能力** | **SWE-bench Verified**（および学習汚染のない SWE-bench Live） | 実在 OSS リポジトリの不具合修正率（`% Resolved`）と回帰・仕様破壊パッチ阻止率 | `vm_fork` 並列仮説探索＋`Verifier VM` 独立検収の有無による解決率・コスト単価の比較 |
| **自律性** | **`incierge-vm` 独自自律ベンチマーク** | 長期継続性・100障害自動復旧・100回非対称ロールバック・過去再利用（A〜D）による複利効率向上 | `ReusePolicy`（`NoReuse` vs `CostGatedReuse`）での `Invalid Reuse Rate == 0%` と `Time to Verified Result` 短縮率 |

---

## 2. 実施順序（`M18` 完了直後）

1. **Phase B-1（M1 実機ネイティブ対決）**：`k6 / wrk`（Lv.1）、`QEMU 11.2.0 (hvf)` & `Virtualization.framework`（Lv.2/Lv.3）、`fio / iperf3` 相当 I/O 計測（Lv.4）、Linux Guest vs 独自 Guest OS の `lmbench` 系マイクロベンチマーク（Lv.5）、独自自律ベンチマークを実施。
2. **Phase B-2（Harbor / 実務エージェント対決）**：`Terminal-Bench` および `SWE-bench Verified` サブセットを `incierge-vm` バックエンド上で回し、解決率・不良パッチ阻止率・1解決あたり総コストを公開可能な再現 JSON として出力。
3. **Phase B-3（Linux KVM 横断比較）**：Linux `/dev/kvm` ノード上で `Firecracker` / `crosvm` との同一ハード比較データを取得。

---

## 3. Post-M18 次期アーキテクチャ拡張ロードマップ（`M18` 完走後に着手する凍結予約項目）

現在進行中の `M01〜M18`（M1 実機での土台完走）のスコープ膨張を防ぐため、現時点ではトレイト境界のみを仕込み、本実装を **`M18` 完走直後の次期フェーズ（Phase C）** として正式予約する。

| 予約ID | 拡張テーマ | 内容と目的（なぜ Post-M18 でやるか） | `M01〜M18` 時点で仕込み済みの接続面 |
| :--- | :--- | :--- | :--- |
| **C-1** | **クラウド／エッジ Confidential VM TEE 本実装** | `ARM CCA Realms`・`Android AVF pKVM`・`AMD SEV-SNP`・`Intel TDX` 実機上でのゲスト物理メモリ暗号化と Remote Attestation Quote（`(kernel_digest, oracle_digest, epoch_id, artifact_digest)` 束縛）。クラウド／マルチテナントホストの root 管理者すらゲスト RAM と `Verifier VM` 判定を覗き見・偽造不能にする。 | Lv.3 `HypervisorBackend` トレイト（`M13`）および Lv.4 `HardwareSigner` ＋ M1 実機 Secure Enclave 物理封印（`M14`） |
| **C-2** | **Lv.1 ホスト制御路の完全ネイティブバイナリ化** | エージェント↔`incierge-vm` ホスト間の制御ソケットからも JSON-RPC を撤去し、固定ヘッダバイナリフレーム＋共有メモリリングへ一本化。HTTP / JSON / MCP / A2A を 100%「外部の旧世界システム向け翻訳アダプタ」へ隔離する。 | Lv.2〜Lv.5 純粋バイナリ 32-byte `IVMI` フレーム（`M11`/`M14`）および Lv.1 `ProtocolAdapter` 分離（`M11`） |
| **C-3** | **Metrology 直結のデータ投影基盤＆自律モデル製造レーン（Parquet/Arrow・SFT/DPO/RLVR・Time-Travel 再実行学習）** | `M14` で基礎として確定・PQC+TEE 封印された不可分原本 `ExperienceAtom`（Event Ledger）＋ CoW `VmCheckpoint` State Store（共通基底＋Dirty 差分で ~95% 容量圧縮）＋ Provenance Graph の上から、用途別に **(1) `Parquet / Arrow` 大規模計測ストア、(2) `Metrology` による因果選別・反証フィルタ、(3) `SFT / DPO / RLVR / ルール抽出` 各種学習器への自動投影、および (4) 過去の失敗 `VmCheckpoint` を数十 µs で復元して新モデルに再挑戦させる Time-Travel On-Policy RL 製造レーン** を構築する（将来の新学習手法にも原本の再加工のみで対応）。 | PQC+Secure Enclave 署名付き不可分単位 `ExperienceAtom`（`M14` 基礎）、Dirty-Page 差分＆多世代平坦化（`M13`）、`Causal Provenance`＆`ReusePolicy`（`M12`） |
