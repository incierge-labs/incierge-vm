# incierge-vm｜10の共通基底モデルとハードウェア非依存（無住所Agent）設計

[DEFINITION_OF_DONE.md](DEFINITION_OF_DONE.md) の全28必須条件（`S01〜S06`, `M01〜M05`, `V01〜V06`, `D01〜D05`, `G01〜G06`）を並行開発・合流させ、かつ特定の物理計算機（固定住所）にも特定の外部通信規格（MCP / A2A 等）にも縛られない自律継続基盤とするための共通基底設計。

---

## 1. Lv.1〜Lv.5 に先立つ 10 の共通設計（Foundation Models）

| モデル | 定義する境界と不変条件 |
| :--- | :--- |
| **1. Execution Model** | 実行単位は `WorkId × Epoch（単調増加世代）× AttemptId` で一意識別される。VMプロセスの正常終了（`exit 0`）や外部Agentの完了通知は実行終了に過ぎず、仕事の完了を意味しない。 |
| **2. State Model** | **作業状態**（vCPUレジスタ・ゲストRAM・CoW作業ディスク）と、**正準状態**（目的・消費済み予算・失効権限・失敗知識・外部副作用実績）を物理的に分離された記憶域に置く。 |
| **3. Identity Model** | **計算状態の複製と権限・主体の複製を厳格に分離する。** `AgentId`・`TaskId`・`ExecutionId`・`VmId`・`Epoch` の5識別子を独立管理し、`vm_fork` でメモリが複製された瞬間、各子VMには新しい `VmId / ExecutionId` を割り当て、**外部確定権限は自動剥奪（仮説ブランチ降格）** する。 |
| **4. Authority Model** | 権限は期限・世代・可逆性クラス・ツールスコープを持つ単調減衰グラント（WAG）として付与する。Fork や Snapshot 復元時はホスト側で権限を再取得・再照合させる。管理VM自身の停止・再生成・世代照合・台帳保護はホスト側 Supervisor が保持する。 |
| **5. Time Model** | 論理世代（`Epoch`）は単調増加する。Snapshot からの復元時は壁時計・乱数源・セッション接続・実行世代を再初期化／再照合し、旧世代の遅延更新を全境界で拒絶する（Fencing）。 |
| **6. Memory Model** | **テキスト記憶とVM世界状態（Causal World-State DAG）の二重再利用**：作業仮説の一時環境は破棄可能とする一方、棄却された仮説・失敗原因・前提条件を外部台帳に保持するのに加え、重要な意思決定分岐点・準備完了点・失敗直前の整合 `VmCheckpoint`（vCPU＋CoW差分RAM＋APFS CoW差分＋前提フィンガープリント）を内容アドレス化された因果DAGとして保存し、**過去の経緯をVMレベルで直接呼び出して別仮説への再分岐や前提変化時の実測再評価に再利用** できる構造とする（呼び出し時は最新 `Epoch` と現行権限を強制再適用する）。 |
| **7. Failure Model** | 判定は `PASS` / `FAIL` / `UNMEASURABLE` / `未実施` の4値とする。検証器停止・証跡欠落・外部応答消失は決して `PASS` に丸めず `UNMEASURABLE`（保留）とする。全拒否による安全試験のみの通過を禁止し、対になる正常系の一度限りの確定を必須とする。 |
| **8. Recovery Model** | **非対称ロールバック**：vCPU・RAM・作業ディスクは整合保存点へ戻す一方、消費済み予算・剥奪済み権限・停止命令・失敗知識・外部副作用履歴は一切巻き戻さない。重複排除のない外部作用で応答が消失した場合は自動再送せず保留する。 |
| **9. Verification Model** | Done Gate は `WorkId, AttemptId, Epoch, ArtifactDigest` を固定して受け付け、独立した初期状態の Verifier VM で検証する。検証後に差し替えられた成果物は採用しない。 |
| **10. External Interaction Model** | **外部世界との関係状態**：VM内部の時間は巻き戻せても外部世界（MCPツール先・A2A委譲先・外部API）の時間は巻き戻せない。外部操作は `ExternalOpId × Epoch × Reversibility` で Snapshot 外の正準台帳に記録し、①並列 Fork 中の不可逆外部操作は Outbox 保留（Done Gate 確定後に単一発火）、②外部 Agent の完了（`A2A Completed`）は `Artifact Received`（未検証受領）として `Done Gate Accepted` と分離、③待機中（Suspend）の外部着信は Lv.1 が代理受領して対象 VM を高速 Resume する。 |

---

## 2. `incierge` 自身の管理VM収容と 3 種の隔離トポロジ（VM Isolation Topologies）

`incierge` をホスト直置きの特権例外に留めず Management VM として収容するとともに、「ホスト仲介通信を持つ環境」と「真の完全エアギャップ環境」を混同せず物理トポロジで3種類に分離する。

* **Host Supervisor（極薄の物理ホスト層）**：起動・強制停止（Kill Switch）・最新 `Epoch` と停止状態の照合・正準台帳の書換保護・Management VM クラッシュ時の再生成・外部規格アダプタ（MCP / A2A / 将来規格）のゲートウェイ終端を担う。
* **Management VM（`incierge` — 横並び Sibling VM / Dom0 型トポロジ）**：Apple M1 等の Nested Virtualization 非対応ハードウェアでも 100% ネイティブ仮想化隔離とサブミリ秒性能を維持するため、Management VM の「内側」で VMM を入れ子実行するのではなく、Host Supervisor 上で Worker / Verifier VM と **横並び（Sibling VM）** として稼働し、Lv.4 制御デバイス／制限付き管理チャネル経由で Host Supervisor に Worker VM 群の生成・分岐・検収を指示する。自身の復旧や自己更新の検収を自身だけに依存させない（第0層 Corrigibility の仮想ハードウェア実装）。
* **Worker VMs（NIC無し・仲介ゲート付き作業空間）**：生 TCP/IP（仮想NIC）も生の秘密鍵も一切持たず、Lv.4 `VirtioWag` / `Capability` デバイス経由で規格中立な操作要求（Intent）のみを提出できる。
* **Independent Verifier VM（真の完全エアギャップ検収空間）**：仮想NICも外部仲介デバイス（`VirtioWag`）も一切接続しない完全遮断VM。Read-Only の正準オラクルと `VirtioTap` / `DoneGate` デバイスのみを持ち、外部通信が物理的に不可能な状態で独立検収を行う。

---

## 3. ハードウェア非依存と「固定住所を持たない Agent」（Distributed / Edge Mobility）

Mac Studio、MacBook、クラウド Linux、Jetson、Raspberry Pi、スマートフォン（Android Virtualization Framework / `pKVM` 等）はいずれも **ARM64** 命令セットで接続できる。特定の端末に仕事を縛り付けないよう、以下の分離を最初から徹底する。

1. **Hypervisor 抽象化（`HypervisorBackend` トレイト）**：
   macOS `Hypervisor.framework`、Linux `/dev/kvm`、Android AVF / `pKVM` 等のホスト仮想化 API 差異を VMM 下層に隔離し、上位の Snapshot / CoW Fork / Lv.4 デバイス規約を共通化する。
2. **ハードウェア抽象化（`PlatformHal` — Lv.5 Guest OS）**：
   CPU命令セット（ARM64 / x86_64）と割り込みコントローラ・タイマー・MMIO物理アドレス配置・起動方式を HAL 層へ分離し、Guest OS コア（MMU・プロセス・IPC・FS・システムコール）の移植性を保つ。
3. **端末寿命から独立した状態スパインと退避・移動（Suspend & Cross-Node Migration）**：
   電力・熱・バッテリー制約・オフライン通信断を前提とし、待機・制約到達時に状態を整合退避して別計算ノード（エッジ ⇄ ローカル母艦 ⇄ クラウド）へ引き継げる構造とする。
