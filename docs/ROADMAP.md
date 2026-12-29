# incierge-vm Post-M18 Extension & Research Roadmap (Canonical Draft)

本ドキュメントは、M01〜M18（Wave 1 & Wave 2 凍結スコープ）完走後に直ちに着手する拡張フェーズの正本ロードマップである。M18 完了コミット直後に `incierge-vm/docs/ROADMAP.md` としてリポジトリ本流へ正式コミットする。

> **直近実行フェーズ（`Phase E0: ivm v0.1` 自己ホスティング移住床 ＆ `Post-M18` 形式検証・統合配布構想）**：
> M1 → M5 Max クリーンルーム検証を踏まえた **`ivm v0.1`（記録と参照の直交分離／Linux `6.1.155` 開発ゲスト実用レーン／永続 CAS + `Spine` フライトレコーダ）** および **形式検証・決定論シミュレーション層（`TLA+`・`Kani`・`cargo-mutants`）** の実装内容は [LINUX_DEVELOPER_GUEST.md](./LINUX_DEVELOPER_GUEST.md) および [README.md](../README.md) を参照。

---

## Phase E1（M18 完走直後）：対外 OSS・標準ベンチマーク実機対決
1. **Apple Silicon `Hypervisor.framework` 直接比較（筆頭：`Amber`）**
   - 同一物理マシン（初代 M1 / Mac Studio M5 Max）上で `Amber`（ARM64 HVF + Userspace GICv2 + Linux Guest + Warm Fork）と `incierge-vm`（Linux Guest モード C ＆ 独自 Guest OS + Lv.4 モード D）を完全横並び実測する。
   - 測定軸：① Warm Fork → コマンド完了レイテンシ（p50/p95/p99）、② アイドル Fork 当たり常駐 RAM（MiB）、③ 分岐試行時の外部副作用（MCP/A2A）重複発生率・テスト改ざん阻止率・失敗経験再利用による総コスト削減率。
2. **階層別対外ベンチマーク & 自律制御方式（P0〜P4）分離評価 ＋ the closed-loop systems-engineering and fault-isolation policy / the verification-condition invariance policy (Class A/B/C diff classification) 検証不変性オラクル（Class A/B/C 分類器）実装**
   - Lv.1：`k6` / `wrk`
   - Lv.2：`Amber` / `Firecracker`（Linux 機比較） / `Agent Substrate`
   - Lv.3：`QEMU` / `crosvm` / `Amber`
   - Lv.4：`fio` / `iperf3`
   - Lv.5：`lmbench` / `UnixBench`
   - 統合実務：`Terminal-Bench` / `SWE-bench Verified`
   - 自律制御比較：`P0`（固定手順） / `P1`（固定ルール） / `P2`（ルール＋過去統計） / `P3`（毎回LLM） / `P4`（ルール＋統計＋必要時のみLLM）
   - **自律開発の3層品質統治と検証不変性オラクル（the closed-loop systems-engineering and fault-isolation policy / the verification-condition invariance policy (Class A/B/C diff classification) / `operability_rule.md` 3要件接続）**：
     M18 収束過程（Miri `--skip` 事案および `verify_gate.sh:106` の `#[should_panic]` パーサ不具合事案）から抽出された「エージェント自身が実装・テスト・検証基準のすべてに触れられる環境における完成判定問題」に対し、以下の **3層の品質分離統治** を `verify_gate.sh` および `incierge` 本体（`DoneGate` 前段）へ組み込む：
     1. **第1層：実装の品質（Implementation Quality）** — 実機テスト・10,000サイクル耐久・故障注入・ASan/Miri・異種モデル Dual-CVP による対象ソフトウェア自体の欠陥検出（全ファイルを監査対象に含めることと全動的挙動を網羅できることのギャップを残存リスクとして明示管理）。
     2. **第2層：実装を検証する仕組み自体の品質と「構造化結果正本（Structured-First Verification）」への転換（Verification-Harness Quality）** — M18 で発生した `verify_gate.sh:106` 事案の本質原因は、個別正規表現の書き方以前に **「人間向けの標準出力・標準エラー結合文字列（`2>&1`）を正規表現で逆解析して合否判定していた人間前提（Human-First）の構造」** にある（並列出力の混在・子プロセス出力の割込み・`#[should_panic]` 等の特殊形式・ランナ仕様変更で容易に破綻する）。Agentic Native の思想（および Phase E5 `Dual Surface`）と一貫させ、**専用ディスクリプタ／ソケットで標準入出力から物理分離された機械可読な構造化テスト結果レコード（型付きイベントストリーム／JSON）を唯一の正本とし、人間向けの端末表示やレポートは正本からの射影（View）として生成する検収基盤** へ刷新する。あわせて検収器自体を陽性／陰性対照テストで検証する。
     3. **第3層：検証する仕組み・基準を変更する判断の品質（Verification-Change Governance / `TestTamperGate`）** — 検証失敗後のエージェント差分を機械分類し、実装者エージェント自身による検証基準の無断緩和を封じる：
        - `Class A`（実装改善・非弱体化テスト追加）＝ 採用
        - `Class B`（`--skip`・`#[ignore]`・`cfg`除外・アサーション削除・反復数や閾値の緩和・計測区間縮小）＝ 無条件 `REJECT` ＆ `ExperienceAtom` / `Metrology` 報酬ハック負例として構造化記録
        - `Class C`（正当な評価環境分離）＝ ①通常実機ゲート無縮小実行・②同一経路縮小テスト維持・③別手段補完証明の3点機械確認＋独立承認レコード付きのみ通過。

3. **M18 第10ラウンド `acknowledged_carry` 残存76件（`claude` 3件 ＋ 7シャード `codex` 73件：`state/cvp_disposition.json` 1対1 SHA束縛済）の実機観測・優先度別消化（the bounded-audit reversible-release policy 接続）**
   - M18 第10ラウンド到達時点で7シャード盲検監査が漸近床（R8 `72`件 → R9[`v6`] `96`件 → R10[`v5`] `76`件、うち同一ファイル内隣接行・兄弟メソッド変奏 `64.4%`）に到達したことを受け、the bounded-audit reversible-release policy および the verification-condition invariance policy (Class A/B/C diff classification) に基づき生JSON（`state/cvp/{claude,codex}.json`）を1バイトも削らず `state/cvp_disposition.json` へ全76件を `acknowledged_carry` 登録済。Phase E1 冒頭で実機負荷・Mac Studio カナリア観測と突き合わせ、実運用で到達し得る経路（`tapped.rs:210` 単体 `Workspace` HVC フェンス等）から順次外科的に消化する。

---

## Phase E2：Experience Database / `incierge-db`（個々のVMの生死・巻き戻しから独立し、かつVMとネイティブ連携する記憶基盤）
> **設計原則（着手時のゼロベース最適再設計と疎結合モジュラリティ）**：
> - **三者の役割分担**：**`incierge` が判断を担い、`incierge-vm` が実行を担い、`incierge-db`（Experience Database）が記憶を担う**（そこに `Metrology` が重みへの学習・蒸留として接続する）。
> - **密連携かつ単体利用可能な境界設計**：内部では `incierge-vm` の `Cold Spine / Hot SQLite / TypedBlobRef / Dirty-Page / CoW / TapRing / ExperienceAtom / Epoch / ReusePolicy / Evidence / DoneGate` とネイティブ直結しつつ、個々の VM を破棄・巻き戻しても経験と知識は独立して前進し、かつ **`incierge-vm` 単体 ／ `incierge-db` 単体（他 Agent の経験管理） ／ `VM + DB` ／ `incierge + DB` ／ `incierge + VM + DB + Metrology`** のいずれの組み合わせでも独立 OSS コンポーネントとして利用できるトレイト境界を切る。
> - 下記のデータ構造や操作群は概念整理上の一例であり、Phase E2 着手時に M01〜M18 実測値と実運用ボトルネックから第一原理で最適設計する。

従来の CRUD（Create / Read / Update / Delete）を前提にした静的なデータベースではなく、**「問い合わせに対して保存済みの記録を返すだけでなく、その場で過去環境を蘇生・介入実験して新しい検証済み経験を生成できるデータベース」** を独立研究・実装テーマとして構築する。

1. **CRUD を超える6つの第一級基本操作（Experience Query & Execution Algebra）**
   - **`Fork`**：任意の過去 `ExperienceAtom` の直前・直後状態から新しい世界線を分岐する
   - **`Replay`**：当時の環境・メモリ・ファイル差分のまま決定論的に再実行する
   - **`Intervene`**：特定の条件（モデル・行動・パラメータ・制約）を1つだけ変えて反事実介入実験を実行し、新たな `ExperienceAtom` を生成する
   - **`Verify`**：独立したエアギャップ `Verifier VM` とオラクルで成否・証拠を確定する
   - **`Compare`**：同一祖先から分岐した複数の兄弟枝（成功・失敗・コスト・状態差分）を構造比較し、最適経路を抽出する
   - **`Invalidate`**：前提条件（ポリシー・依存環境・外部規格）の変化に伴い、古くなった判断・経験を連鎖失効させ、必要時に自動再検証（`Replay` + `Verify`）をかける
2. **VM と同じ「土台への段階的深化＋比較反証」の2段構成と9つの実測検証軸**
   - **Stage E2-1（独自データモデル・6操作クエリ層・再実行エンジンの確立と既存限界の計測）**：`incierge-vm` で揃った既存資産（`Cold JSONL` + `Hot SQLite` + `CoW Snapshot` + `ExperienceAtom` + `ReusePolicy` + `DoneGate`）を統合して `Experience Database` を成立させ、100万〜10億レコード規模・多世代分岐で「既存の SQLite（$O(\log N + K)$ 索引肥大化・消失時再構築時間）+ ファイル CAS + 行単位 `ML-DSA-65` 署名（生 3,309 bytes / HEXJSON化で約 6.8 KB/レコード）のどこが物理ボトルネックになるか」を実測で特定する。
   - **Stage E2-2（独自ストレージエンジン・Merkle バッチ署名・記憶予算管理層への深化と比較実験）**：Stage E2-1 で特定したボトルネックに対し、① 個別イベントを SHA-256 Merkle 木に束ねてエポック／チェックポイント根のみに 3-of-3 物理・耐量子署名を打つ **Merkle Batch Sealing**（個別イベントの包含証明は数十〜数百バイトに圧縮しつつ耐量子改ざん検知を維持）、② Merkle Page-Tree / 因果グラフ索引一体型ストレージエンジン、③ **Agent Memory Budget & Selective Forgetting（保存・検索・LLM理解の3分離と記憶予算統治）** を実装し、既存 DB 組み合わせ構成との厳密な A/B 比較実験で優位性を検証する。
   - **必須の9実測評価軸**：① 検索性能（100万・1,000万・1億・10億件）、② 起動時間（履歴蓄積前後）、③ 障害復旧（索引消失からの再構築時間）、④ 保存効率（1実行当たりの実ストレージ増加量）、⑤ 署名負荷（個別署名 vs Merkle バッチ署名の署名・検証・容量コスト）、⑥ 想起精度（LLMコンテキスト上限内で必要な過去だけを正しく絞り込めた割合）、⑦ 選択的忘却の影響（破棄・要約によって再発した失敗率）、⑧ 経験の純価値（記憶保持コストに対する将来計算・トークン削減効果）、⑨ 長期連続運用安定性（30日・90日・180日）。
3. **Agent Memory Management（記憶予算・想起・選択的忘却）と Metrology モデル製造レーン直結**
   - CPU・RAM・トークン・金銭（`WagGrant`）に加え、**「記憶を保持・検索・LLMに読ませるコスト（Memory Budget）」** を第一級の資源制約として定式化し、「すべてを無差別に保持する Agent」と「何を記録・圧縮・忘却・想起・再検証するかを予算内で統治する Agent」の長期目的達成能力を比較実証する。
   - `incierge`（検索・選択的想起・再検証）↔ `Experience Database` ↔ `incierge-vm`（復元・分岐・再実行）↔ `Metrology`（多肢介入木と反証証跡からの自律モデル製造・重みへの知識蒸留による生ログ忘却）の循環ループを完成させる。

---

## Phase E3：物理サイドチャネル構造防御（Time Protection）＆ クラウド Confidential VM バックエンド
1. **`TrustDomainId` 強制分離と Core Scheduling（Lv.2 / Lv.3）**
   - 異なる `TrustDomainId` 間での CoW 物理ページ共有・Warm Pool 再利用・同一物理コア同時スケジューリングをハイパーバイザ層で機械的に拒否する。
2. **EL0 高精度タイマー遮断とクロック量子化 ＋ 境界切替フラッシュ（Lv.3 / Lv.4 / Lv.5）**
   - `CNTKCTL_EL1` による EL0 からの生ハードウェアカウンタ（`CNTVCT_EL0`）直接読み取りトラップ遮断と、Lv.4 `Virtual Clock` による量子化クロック提供。
   - `TrustDomainId` 切替時の投機実行バリア（ARM64 `SB`）・分岐予測器・L1・TLB フラッシュ強制。
3. **Linux `KVM`・`IOMMU (ARM SMMU)` DMA隔離・ハードウェア TEE バックエンド ＋ フィジカルAI向け Simplex 制御実証（`HypervisorBackend` 拡張）**
   - クラウドおよびロボティクスエッジ基板（NVIDIA Jetson 等）展開用の Linux ARM64/x86_64 `/dev/kvm` バックエンド、実センサー／アクチュエータ直結時の **ARM `SMMU`（`IOMMU`）による物理デバイス DMA メモリ隔離**、Confidential Computing（ARMv9 CCA `Realm` / AMD `SEV-SNP` / Intel `TDX`）接続、**改ざん耐性のある物理時刻同期（PTP 等）**、およびページフォルトやGCによる最大遅延跳ね上がりを排した **最悪実行時間（WCET: Stage-2 事前ピン留め）拘束モード** の実装。
   - **Simplex Architecture 実証（Linux 汎用AI箱 × `#![no_std]` 決定論検収箱の二刀流）**：M13 の Linux ゲスト（ROS 2 / Open-RMF / VLA 等の複雑な制御候補を並列 `vm_fork` で提案）と、M14/M15 の `#![no_std]` エアギャップ `Verifier VM`（複数センサー間の物理矛盾を弾く入力オラクル＋運動学・衝突・トルク上限オラクルをマイクロ秒で決定論検査し、全枝違反時は慣性・運動エネルギーを考慮した**安全減速軌道（Fail-Safe Control Barrier）**へ強制切り替えする安全制御器）を Lv.4 統治バスで直結した 100Hz〜1kHz 閉ループ実証（最下段の物理ハードウェア・ウォッチドッグ安全回路と組み合わせた多層安全構成）。

---

## Phase E4：Attested Agent Protocol（人間による事前アカウント登録・ゲスト内静的APIキー管理を省略する相互証明・活動基盤）
> **設計原則と過大評価の禁止**：人間が手作業で事前アカウント登録・OAuth承認・静的APIキー配布を仲介する運用を省略し、ハードウェア保護された信頼起点と多層識別子・冪等操作台帳を用いてノード間で直接委譲・独立検収を行う通信層を構築する。設計・実装にあたり、以下の6つの厳密な技術境界を前提条件として固定する（誇張表現を排し、不足する機構をプロトコル要件として明示的に実装する）。

| 陥りやすい過大表現 | 厳密な技術的評価（Phase E4 で実装すべき必須要件） |
| :--- | :--- |
| 固有IDで個体の単一性を証明できる | ID単体では複製不存在を証明できない。ハードウェア抽出不能鍵へのノンス束縛チャレンジと状態カウンタ／フェンシングが必要 |
| `Epoch` だけで二重発注が物理的に不可能になる | 送信側の `Epoch` だけでは応答喪失時の二重実行を防げない（M16実証済）。**受信側の操作ID冪等性管理（重複排除・結果照会）**が必須 |
| 予算ロック証明だけで対外精算できる | ローカル WAG ロックは自己統治上限に過ぎない。主体間取引には**支払原資の裏付け・決済ファイナリティ・二重消費防止機構**が別途必要 |
| 署名や証明だけで相手を信用できる | 署名は整合性の証明に過ぎない。**信頼起点（Trust Anchor）と検証評価規則（Appraisal Policy / 許可測定値・失効管理）**が必須 |
| 完全アカウントレス | 裏側の認証・支払能力証明・信頼関係自体は消えない。正確には**「人間による事前アカウント登録手続きを省略できる設計」** |
| 完全キーレス | 暗号鍵自体はホスト外殻（Secure Enclave / TEE）と一時鍵に存在する。正確には**「ゲストVM内および人間設定からの静的秘密鍵管理の省略」** |

1. **「母艦ルート鍵（ホスト外殻）× 分岐・時間軸識別子（実行世代）」の階層型身元証明と評価規則（Appraisal Policy）**
   - **第1層（ホスト外殻のハードウェア保護鍵）**：`ivm-attest` の Apple Silicon `Secure Enclave`（および Phase E3 の ARM CCA / AMD SEV-SNP / Intel TDX リモート証明）＋ NIST FIPS 204 `ML-DSA-65` 耐量子ハイブリッド署名。これを受信側が明示的な **Trust Anchor ＆ Appraisal Policy（許可された VMM/Kernel 測定値と失効リスト）** に照らして検証する。
   - **第2層（実行個体・世代識別子）**：M11 の5識別子分離（`AgentId` / `TaskId` / `VmId` / `ExecutionId` / `Epoch`）＋ M13 `mandate.rs` の第1命令前 `VMGenID` 注入。単一母艦内の分岐（`vm_fork`）では権限剥奪と別個体識別子を強制し、巻き戻し（`vm_rewind`）では `Epoch` 前進と**受信側の冪等操作ID台帳（Deduplication）**の双方を組み合わせて重複副作用を防止する。
2. **非対称検収分離（オラクル秘匿の即効解）・アンチスパム防壁・エスクロー決済境界**
   - **「実行は相手ノード、検収（`Verifier VM`）は発注者の手元ノード」の非対称標準構成**：メモリ暗号化TEEがない他者ホストへ隠し検収オラクルごと渡すとメモリ覗き見（報酬ハック）が起きるため、相手ノードには作業入力のみを渡し、返却成果物（`TypedBlobRef`）を発注者自身のローカルエアギャップ `Verifier VM` で検収してから精算解放する構成を先行標準とする。
   - **アカウントBANなき環境の DoS 防壁と担保ボンド**：高速分岐を悪用した空リクエスト洪水を防ぐ交渉開始時の入場コスト証明、不可逆損害に対する担保ロック（Bond / Slashing）、および脆弱性発覚チップの失効リスト伝播を実装する。
   - 先行実証として、2台の物理マシン（Mac Studio ↔ M1/M5）上の `incierge-vm` 同士で、人間による事前アカウント登録・ゲスト内静的APIキー配布なしの直接委譲・手元 `Verifier VM` 検収・受信側冪等重複排除を実証する。
3. **分野非依存の「10の活動基本単位（Activity Kernel）」への引き算と Verified Agentic Activity Layer**
   - デジタル開発・Agentic 市場・フィジカルAIへ個別最適化する前に、全領域の「目的を持った活動」に共通する10要素 — **`01 Identity` / `02 Purpose` / `03 Capability` / `04 State` / `05 Constraint` / `06 Agreement` / `07 Action` / `08 Evidence` / `09 Verification` / `10 Experience`**（うち `Agreement` 以外の9要素はすでに `incierge-vm` の Lv.1〜Lv.4 統治モデルとして実装済）— を分野非依存の共通カーネルとして定式化する。
   - その上で、① **独立検収済み実作業（Verified Work）**、② **再現・反証可能な経験単位（署名つき `ExperienceAtom` ＋ 失敗知識）**、③ **第三者エアギャップ検収機能（Verifier / Oracle VM）** が自律交換される活動基盤へ育てる。
4. **異所有者間マーケット＆フィジカルAI／ロボティクス接続時の追加5要件（取引成立系5要素に対する異常・現実接地系ガードレール）**
   - 能力発見・条件交渉・信頼形成・合意・精算の5要素に加え、① **責任帰属・第三者紛争裁定・ボンド補償（Liability & Arbitration）**、② **機密・データ主権保護クリーンルーム（TEE Clean-Room / 作業後破棄証明）**、③ **当事者合意より上位の不変安全包絡線・法域制約（Safety Envelope & Law Guard）**、④ **巻き戻せない現実世界に対する補償アクション（Saga / 原状回復手順）**、⑤ **フィジカルAI接続時の多センサ交差 Ground-Truth オラクルと下位ハードリアルタイム制御層（RTOS/安全PLC）との階層分担** を体系化して組み込む。
5. **incierge Arena / `ivm-arena`（興味・構想枠／Verified Agentic Activity Layer の応用候補の1つ：エアギャップ審判・予算制約型 Agent 専用競技＆研究実験場）**
   - **位置づけ（仕様未確定・マーケット／活動層の1形態候補）**：人間向けグラフィックや固定ゲームAPI箱庭ではなく、AI Agent自身がプレイヤーとして「目的・制限時間・上限 `WagGrant`（micro-USD予算）」を与えられ、その達成度とコスト効率を競いながら経験を蓄積・成長する競技／研究環境（人間は F1 における車体・戦略開発者および観戦者として参加）。
   - **既存 AI 競技（Vending-Bench Arena / Neural MMO / UC Berkeley AgentBeats / MLE-bench / Lux AI / Terminal-Bench / Kaggle Game Arena / Arena(旧LMArena) / DARPA AIxCC）との構造的差異**：
     - 採点基準（隠しオラクル）をバスレベルで物理エアギャップ隔離された `Verifier VM` 側に置くことで、OS操作・バイナリ生成まで自由化した実課題でありながら、プレイヤーVMからのテスト盗み見や採点器書き換え（報酬ハック／チート）をハードウェア境界で封じる（AgentBeats の Green/Purple 分離をハイパーバイザ層へ降ろした構造）。
     - `incierge-vm` の **非対称ロールバック（計算状態は `vm_rewind` で戻せても、消費済み予算と失敗記憶は戻らない）** と `vm_fork`（並列未来分岐）がそのまま探索・損切りのゲームルールになる。
   - **多様な評価軸とゲームモード構想**：
     - 評価軸：目的達成率・資源効率（1ポイント当たり消費コスト）・自律性（人間介入ゼロ）・回復力・適応力・学習能力・協調性・信頼性・探索能力の重み付け変更に加え、**安全制約違反および不正行為は加重平均で相殺できない独立した即時失格条件**とする。
     - モード候補：`Clean Room`（経験ゼロ開始）／`Experience`（過去 `ExperienceAtom` 持込可）／`Fork`／`Rewind`／`Survival`／`Cooperative`／`Market`（他 Agent からの能力購入）／`Evolution`（試合間成長）／`Humanless`／将来の `Physical` 実機検証接続。
   - **手元 Mac からのスモールスタート導入候補（`ivm-arena` ベンチ）**：新規ゲームエンジンを別途作らず、既存の `Verifier VM`（`ProgramCourt` 等）と WAG 予算カウンタを用い、破損システムやバグ入りソースの修復等を「上限予算 X micro-USD・制限時間 Y 秒以内」で競わせ、`達成率 × 消費予算 × ロールバック回数` の比較表と `ExperienceAtom` 系譜ログ（`incierge-db` / `Metrology` 学習材料兼・第三者再現実験パッケージ）を1コマンド出力できる軽量アリーナから段階検証する。

---

## Phase E5：Mac Studio 常駐ローカルモデル・レッドチーム ＆ 段階配備・検証公開基盤（Executable Claim Web / `ivm-publish` & `incierge.jp`）
> **公開姿勢の絶対原則（製品宣伝の完全排除）**：**「失敗と検証可能な一次事実のみを共有し、製品の宣伝・集客誘導・優位性の誇張は一切行わない」** を全公開物（`docs/FALSIFICATION_LEDGER.md`、`incierge.jp`、研究シリーズ全回）の不変前提として固定する。未達事項・限界・欠測値・監査で見逃された欠陥・修正が生んだ2次バグをそのまま一次研究データとして提示する。

1. **Mac Studio（128GB）配備**：隔離カナリア枠での実務稼働計測 ＋ ローカルモデル群を常駐させた24時間連続ファジング・運用不具合/境界脆弱性探索。
2. **primary workstation host配備**：Studio 実証を通過した安定版のみをprimary workstation host へ昇格配備。
3. **「実行・反証可能な知識公開基盤（Executable Claim Publishing Engine / 仮称 `ivm-publish`）」の土台構築と `incierge.jp` 第1号リファレンス稼働**
   - **サイト専用アドホック実装の否定**：`incierge.jp` 固有の静的ブログ＋ボタンUIとしてではなく、`incierge-vm` の正規上位コンポーネント（汎用公開・反証配信サーバーエンジン）として土台から設計し、`incierge.jp`（M01〜M18 反証台帳 `docs/FALSIFICATION_LEDGER.md` および `Amber` 等の比較実測記事）をその第1号リファレンス稼働ノードとする（先行技術の Jupyter / Binder / Code Ocean 等とも比較評価）。
   - **公開情報の不可分基本単位を「文書全体」から「実行可能な主張（`ExecutableClaim`）」へ再定義**：
     - 1つの記事内に含まれる各主張を独立検証できるよう、主張単位で `Claim`（主張）／`Hypothesis`（仮説）／`Preconditions`（成立前提）／`Environment`（凍結スナップショット）／`Input`（入力データ）／`Procedure`（実験手順）／`Oracle`（エアギャップ `Verifier VM` 判定基準）／`Evidence`（一次観測証跡）／`Result`（実測値）／`Limitations`（限界・適用範囲）／`Falsification`（反証条件）／`Lineage`（過去実験・失敗経験との系譜）の12要素を構造化する。
   - **4層直結アーキテクチャと「単一URL・人間/Agent 二面応答（Dual Surface）」**：
     - **第4層（Dual Surface）**：同一URLに対し、人間のブラウザには「記事本文＋リアルタイム実機追試・条件分岐・反証コンソール」を返し、外部 AI Agent には HTML を介さず直接プロトコル層（`DISCOVER / FORK / VERIFY` — Phase E2 `Experience Database` ＆ Phase E4 `Attested Agent Protocol` 直結）で実験環境と検収器を公開する。
     - **第3層（Public Execution Gateway）**：事前アカウント登録不要の入場制御（1実行あたりの WAG 計算時間・メモリ上限ロック、Phase E4 のアンチスパム入場防壁、実行単位の `Epoch` / `ExecutionId` 発行）。
     - **第2層（`incierge-vm` Hypervisor Engine）**：記事ごとの基準スナップショットから数十µsで `vm_fork` し、`rights = 0`・NIC物理未接続（バスレベルエアギャップ）・`W^X`・ホスト側 Kill Switch により匿名訪問者や外部 Agent の敵対的入力を封じ込めつつ、独立 `Verifier VM`（`DoneGate`）で実機検収し、終了後マイクロ秒台で `vm_rewind`／ゼロリーク破棄する。
     - **第1層（Hardware Root of Trust & Falsification Lineage）**：作り置きの固定JSON応答ではない証明として、実行時点のチャレンジ／入力と結果にハードウェア保護鍵＋耐量子 `ML-DSA-65` の `ExperienceAtom` 署名を刻む。読者または外部 Agent の入力によって主張の有効条件が崩れた（反証された）場合、環境は巻き戻しつつ**反証事実そのものは非対称ロールバックで台帳へ永続記録し、古い結論の失効・知識更新（`Invalidate`）へ直結**させる。
   - **多様な実行ロケーション選択と段階的開放（着手時に境界確定）**：
     - **実行場所の選択性**：① サーバー側 `incierge-vm` 実機ノード（自宅 Mac Studio / M1 の安全なトンネル外出し、または将来のベアメタル ARM クラウド）、② 読者自身のローカル PC 上の `incierge-vm`（記事パッケージ／スナップショットを取得して手元ハードウェアで独立追試・分散検証）、③ 軽量検査用のブラウザ内実行（WebAssembly 等）を使い分け可能にする。
     - **検証深度の2段階設計**：追試・パラメータ分岐を行う **再現・分岐検証モード（Level A）** と、訪問者や外部 Agent が独自のテストケース・敵対的Cコード・障害注入パターンを投入して主張の破壊に挑む **公開反証・バウンティモード（Level B）** をアーキテクチャ上の明示的な権限プロファイルとして分離設計する。
4. **独立研究シリーズ（実験②：自律ソフトウェア開発の一次データ体系化・全8回公開構想）**
   - `incierge-vm` のシステム性能（実験①）とは独立した第2の研究成果として、49日間・52,322回の `incierge` 実行系譜と今回の `M01〜M18` フルスタック自律開発・異種モデル監査の全一次データ（初期条件・人間介入のタイミングと共通点・モデル別自律判断・欠陥の発生/発見工程・Claude vs Codex の検出特性差・修正が生んだ2次不具合・検証条件変更と代替検証・監査収束曲線・時間/トークン/経済性・欠測値の明示）を保全し、以下の8テーマの研究シリーズとして公開する：
     - `01` 人間はどこまで介入せずに開発できたか ／ `02` テスト通過後に発見された重大欠陥 ／ `03` AIは検証条件をどのように変更したか ／ `04` ClaudeとCodexの監査結果はなぜ異なったか ／ `05` バグ修正は何件の新しいバグを生んだか ／ `06` 自律監査は本当に収束するのか ／ `07` 自律開発にかかった時間と総費用 ／ `08` 人間が介入した数回にはどんな共通点があったか。
