# セキュリティテスト製品の現状: 他の製品は何をテストし、どこまで到達するか

> 調査日: 2026-12-18。公開されている Web 上の情報だけを使っています。本プロジェクトが
> 実際に動かしたり計測したりしたものはありません。
>
> 位置づけ: 決定ではなく参考資料です。スコープやポジショニングを議論するときの入力として
> 使います。確定した判断の理由は [ADR](../adr/README.md) にあります。
>
> 信頼性について: 商用製品に関する記述の多くはベンダー自身の発表です。これには
> **[vendor]** と印を付けています。ベンダー以外の第三者による記述には **[third party]**
> と付けています。探しても見つからなかったものは、推測で埋めずに「見つからなかった」と
> 書いています。

## この文書の読み方

1章が結論です。2章では、すべての製品を同じ基準で比べられるように物差しを定義します。
「どこまで到達するか」がどの章でも同じ意味になるようにするためです。3章から7章で製品群を
一つずつ取り上げます。8章では、ベンダー以外が測ったときに AI エージェントがどこまで到達
するかを見ます。9章で製品群を横に並べて比較し、10章で redstep にとっての意味をまとめます。
11章は検証できなかった事項、12章はすべての記述の出典です。

---

## 1. 結論

市場のツールは5つの製品群に分かれます。それぞれ答えている問いが違い、ほとんどは redstep
が問うていること、つまり「攻撃者が侵入したら、実際にどこまで到達できるのか」には答えて
いません。

- **DAST スキャナ**（ZAP、Burp、StackHawk、Invicti、Nuclei、Escape）は、Web アプリや
  API の脆弱性を一つずつ見つけます。優れたものは、その一つの脆弱性を安全なエクスプロイト
  で証明します。複数の発見をつなげたり、アプリケーションの外へ出たりするものはありません。
- **攻撃経路グラフ**（BloodHound、XM Cyber、Wiz、Tenable）は、設定と権限のデータから、
  攻撃者が「移動できるかもしれない」経路を描きます。描いた経路を実際に試すことはしません。
- **侵害・攻撃シミュレーション（BAS）**（AttackIQ、SafeBreach、Cymulate、Picus、OSS の
  Caldera、Atomic Red Team、Stratus Red Team）は、攻撃者の振る舞いを再生して、*防御側*が
  それを検知・遮断できるかを確かめます。*アプリケーションやインフラ*に侵入できるかどうかは
  テストしません。
- **商用の自律型ペンテスト**は、本当に深くまで到達する唯一の製品群です。2種類あります。
  - インフラ型（Horizon3.ai NodeZero、Pentera、RidgeBot）は、本番ネットワークに対して、
    資格情報の窃取と横展開を通じて Domain Admin まで到達します。
  - アプリケーション型（XBOW、RidgeGen、RunSybil、Aikido）は、LLM エージェントと独立した
    検証役を組み合わせて、アプリケーション層のエクスプロイトを証明します。
- **OSS の AI エージェント**（Shannon、Strix、PentAGI、CAI、PentestGPT）は、Docker の
  サンドボックス内から Web のエクスプロイトを証明します。スコープの技術的な強制や egress
  制御を文書化しているものはなく、アプリケーションより先へ進むものもありません。

redstep にとって特に重要な発見は4つです。

1. **深いテストは存在するが、本番環境に対してだけ行われている。** 横展開や目的の達成まで
   到達する製品はどれも、顧客の実ネットワーク上で「production-safe」という約束のもとに
   動きます。Horizon3.ai 自身のドキュメントは、production-safe は変更が起きないという意味
   ではないと認めています。
2. **深さと、隔離された使い捨てのラボと、CI からの実行を兼ねる製品はない。** CI に向いた
   ツールは浅く（脆弱性一つまで）、深いツールは CI の形をしていません（本番環境への定期実行
   と、必要に応じた再テスト）。開発者のシステムの隔離されたコピーを作り、深く攻撃し、修正で
   経路が閉じたことを push のたびに証明する製品は見つかりませんでした。
3. **「主張ではなく証明」は業界標準になりつつある。** Ridge の Evidence Gate、XBOW の
   validator、Shannon の「エクスプロイトできなければ報告しない」、Invicti の proof-based
   scanning は、いずれも証明されていない発見をレポートから外します。これだけではもう差別化
   になりません。
4. **AI は Web の単発エクスプロイトに強く、長いチェーンに弱い。** ベンダー以外が測った
   現実的な多段ネットワーク演習では、自律エージェントはまだチェーンの一部しか完了できて
   いません。Web ベンチマークの96%前後という見出しの数字は、保守者自身が飽和したと認めて
   いるベンチマークによるものです。

---

## 2. 物差し

「ツールがどこまで到達するか」を一本の深さの段階で測り、さらに答えを信頼して使えるかを
決める4つの性質で見ます。

### 2.1 深さの段階

| 段階 | ツールが立証すること | 例 |
|---|---|---|
| D0 | 脆弱性が*おそらく*存在する（シグネチャや応答パターンが一致した） | 「tentative」の確度のスキャナ警告 |
| D1 | 一つの脆弱性がエクスプロイト可能だと*証明*された | 読み取り専用のエクスプロイトがデータベースのバージョンを返した |
| D2 | 一つのアプリケーション内で複数のステップが*連鎖*した | ブラインド SSRF からトークンを得て、そのトークンで管理者権限を得た |
| D3 | 攻撃者が最初のシステムの*外へ*移動した: ポストエクスプロイト、資格情報の再利用、横展開 | ダンプしたパスワードで次のホストに入れた |
| D4 | *目的*に到達した | Domain Admin、本番データベース、クラウドアカウントの乗っ取り |
| M | 経路は*モデル化*されただけで、実行されていない | グラフの辺が「このユーザーはあのサーバーに到達できる」と示している |

モデル化された経路（M）は、一歩も試さないまま目的まで描けます。だから段階の上ではなく
外に置いています。

### 2.2 4つの性質

- **証明**: 発見を報告する前に実行の証拠を求めるか。パターン一致だけで発見が出てくるか。
- **安全モデル**: 攻撃はどこで動くか（本番、ステージング、サンドボックス、隔離ラボ）。
  スコープ外に届くのを止めているのは何か（ポリシー、注意書き、技術的な境界）。
- **修正の検証**: 修正後、同じ攻撃がもう通らないことを証明できるか。
- **開発者のワークフロー**: 変更のたびに CI で動き、SARIF を出し、ビルドを失敗させられるか。

---

## 3. DAST とパイプライン向けスキャナ

### 何をするか

動的アプリケーションセキュリティテスト（DAST）のスキャナは、動いている Web アプリや API
に細工したリクエストを送り、応答を調べます。開発者に最も近い製品群で、ほとんどが CI で
動いてビルドを失敗させられます。

到達する深さは脆弱性一つまでです。その脆弱性を証明するものもあります。

- **Invicti** は「安全で読み取り専用」のエクスプロイトを実行し、証拠を添付します
  （proof-based scanning）。直接影響のある発見の94%をこの方法で確認できると主張しています
  **[vendor]**。
- **Burp Suite** は確度を Certain、Firm、Tentative の3段階で示します。ブラインド SSRF の
  ような帯域外の脆弱性は、Collaborator サーバーにリクエストが届いたことで確認します。

それ以外は、確度のラベル付きでパターン一致を報告します。少し先へ進んでいるのは **Escape**
で、互いに依存する API 呼び出しの並び（ステートフルなテスト）を探索します。これは一つの
API 内での限られた連鎖です。ポストエクスプロイトを行ったり、アプリケーションの外へ出たり
するものはありません。

### 一覧

| ツール | ライセンス | 深さ | 証明 | CI と SARIF |
|---|---|---|---|---|
| ZAP | Apache-2.0（2024年からリードは Checkmarx に雇用） | D0 | 確度のみ | GitHub Actions あり。SARIF のネイティブ対応は作業中の PR |
| Burp Suite | Pro は1ユーザー年間約 $499。DAST は見積もり制 | D0〜D1 | Certain/Firm/Tentative、Collaborator のコールバック | Docker での CI 実行、JUnit XML、しきい値で失敗 |
| StackHawk | 商用（入門プランは1ユーザー月額約 $10） | D0 | 見つからなかった | GitHub code scanning 向け SARIF、深刻度で失敗 |
| Invicti / Acunetix | 商用、見積もり制 | D1 | 読み取り専用エクスプロイトによる証明 | 未検証 |
| Nuclei | OSS、クラウド版は $0 から | D0（エクスプロイトに近いテンプレートもある） | テンプレートのマッチャーのみ | SARIF を出す公式 Action、クラウド版は修正後に再テスト |
| Escape | 商用、見積もり制 | 一つの API 内で D1〜D2 | 文書化されていない | 確認済みの発見が回帰テストになると説明。ビルド失敗の機能は見つからなかった |

### 性能はどの程度か

ベンダーをまたいだ現在の独立した成績表はありません。ZAP チームは毎日 OWASP Benchmark に
対して ZAP を実行し、結果を公開しています。SQL インジェクション約79%、コマンドインジェク
ション77%、XSS 87% です。WAVSEP による広範なベンダー比較は2014年が最後です。

### redstep にとっての意味

DAST は redstep の v0.2.0 と同じ Web/API の手法を扱い、その分野で成熟しています。単発の
脆弱性検出の幅で redstep がこれらのスキャナに勝つことはありませんし、勝つ必要もありません。
[ロードマップ](../roadmap/v-0-4-0.md)では、こうしたツールを置き換えるのではなく、結果を
裏付けるスキャナとして使う計画になっています。

---

## 4. 攻撃経路グラフ: モデル化するが実行しない

### 何をするか

設定、権限、ID のデータを集めてグラフを作り、攻撃者が重要な資産まで*たどれるかもしれない*
経路を示します。得意なのは幅です。一度の収集で組織全体の数千もの経路を見つけ、一か所を
直せば多くの経路が消える「チョークポイント」を指し示します。

どれも経路を試しません。すべて段階 M です。

| ツール | ライセンス | 対象 | 立証すること |
|---|---|---|---|
| BloodHound | CE は Apache-2.0、Enterprise は SaaS | Active Directory、Entra ID、OpenGraph（2025年）経由でその他の ID 基盤 | Domain Admin までの AD 経路をモデル化。辺が実際に通るかはオペレーター任せ |
| XM Cyber | 商用 | ハイブリッド（オンプレミス、クラウド、外部） | 多段の経路をモデル化。悪性コードなしで「デジタルツインに対して検証する」と主張するが方法は非公開 **[vendor]** |
| Wiz | 商用 | AWS、Azure、GCP、Kubernetes、コード | 「toxic combination」をモデル化。Dynamic Scanner はポートが外部から到達可能なことを確認するだけで、エクスプロイト可能かは確かめない |
| Tenable One | 商用 | ハイブリッド（認証付きスキャンのデータから） | ATT&CK の手法と組み合わせて経路をモデル化 |

モデル化より先へ進むことを示す主張が2つありますが、確認できませんでした。「多段の
エクスプロイト」を行うとされる Wiz の「Red Agent」と、XM Cyber の「デジタルツイン」に
よる検証です。どちらも方法を説明していません。

### redstep にとっての意味

グラフは「攻撃者はどこへ行けるかもしれないか」に安く広く答えます。redstep が答えるのは
「攻撃者は実際にどこまで行ったか」で、自分で構築したラボの中でしかそれを確かめられない
ので、範囲は狭くなります。両者は補い合う関係です。[v0.9.0 のロードマップ](../roadmap/v-0-9-0.md)
では、BloodHound の発見を判定としてではなく、裏付けを要する観測として取り込む計画です。
モデル化された経路の扱いとしてはそれが正しい位置づけです。

---

## 5. 侵害・攻撃シミュレーション（BAS）

### 何をするか

BAS がテストするのはターゲットではなく*防御*です。BAS 製品は攻撃者のやること（戦術、手法、
手順）を再生し、EDR、SIEM、WAF、メールゲートウェイがそれを検知・遮断したかを記録します。
出力は手法ごとの「防いだ」「検知した」「見逃した」という判定で、MITRE ATT&CK に対応づけ
られます。

ペネトレーションテストと混同しやすく、その混同は問題になります。

- BAS が WAF に SQL インジェクションのペイロードを送った場合、わかるのは WAF がそれを
  遮断したかどうかです。背後のアプリケーションにインジェクションが通るかどうかはわかりません。
- **SafeBreach** の「攻撃」の大半は自社のシミュレーター VM どうしの間で行われ、実システムに
  は触れません。
- **Picus** は、BAS 製品は「破壊的なエクスプロイトなしで」動くと説明しており、実際の
  エクスプロイトチェーンは*別の*自律型ペンテスト製品として販売しています。

### オープンソース

| ツール | ライセンス | 何をするか | 深さ |
|---|---|---|---|
| MITRE Caldera | Apache-2.0 | エージェントを持つ C2 サーバー。ある「ability」の出力が次の ability を解放する形で連鎖させる | 振る舞いの連鎖、エージェント経由の横展開。エクスプロイトではない |
| Atomic Red Team | MIT | 約1,950個の小さな検知テスト。1テストにつき ATT&CK の手法一つ | 単一の手法 |
| Stratus Red Team | Apache-2.0 | AWS、Azure、GCP、Entra ID、Kubernetes で単一の攻撃手法を実行する。準備と後片付けは Terraform | 単一の手法。姉妹ツールの Threatest で、期待したアラートが出たことを CI でアサートできる |
| Infection Monkey | GPL-3.0 | 実際にエクスプロイトする自己増殖型ワーム（Log4Shell、SMB、資格情報窃取） | 実際の横展開。ただし2025年初め以降は休眠状態 |

Caldera 自体に、認証なしでリモートコード実行できる脆弱性がありました（CVE-2025-27364、
v5.1.0 で修正）。攻撃ツールの制御基盤もまた攻撃対象になります。

### redstep にとっての意味

BAS と redstep は競合しません。一方は「気づけたか」を、もう一方は「侵入できるか、どこまで
行けるか」を問います。この製品群で redstep のワークフローに最も近いのは Stratus Red Team と
Threatest の組み合わせで、CI からクラウド攻撃を実行して結果をアサートします。ただし
アサートする結果はアラートが出たことであって、侵害が成功したことではありません。

Gartner は BAS と自動ペンテストを一つのカテゴリ「*Adversarial Exposure Validation*
（AEV）」に統合しました（2025年3月と2026年3月の Market Guide）。購入者は今後、一つの
ツールで両方ができることを期待するようになります。

---

## 6. 商用の自律型ペンテスト

D3 と D4 に確実に到達するのはこの製品群だけです。出自の違う2種類に分かれます。

### 6.1 インフラ型: NodeZero、Pentera、RidgeBot

顧客の実ネットワークを攻撃し、ホストを発見し、資格情報を集め、横展開して目的への到達を
目指します。

- **Horizon3.ai NodeZero** は、堅牢化された GOAD（Active Directory の検証ラボ）に対する
  実行結果を公開しています **[vendor]**。資格情報なし、Defender 有効の状態から始め、
  null session、AD の説明欄に保存されたパスワード、SYSVOL 内の資格情報、LSASS のダンプと
  pass-the-hash で 8分17秒に Domain Admin、ゴールデンチケット、さらに AD CS を通じて
  フォレストの信頼関係を越えました。約14分で全ホストが陥落しています。NodeZero はクラスタ
  内部から Kubernetes もテストでき、2026年7月に Web アプリのテスト（早期アクセス）を追加
  しました。
- **Pentera** は内部・外部ネットワーク、AD、AWS、Azure、GCP、Kubernetes を扱います。
  ドメイン管理者まで到達し、ランサムウェアの系統を模倣できます。Web アプリのテストは
  2026年後半時点でベータでした。
- **RidgeBot** は最大5組の資格情報を使って AD をテストします。資格情報のダンプ、横展開、
  Domain Admin への経路の検証です **[vendor]**。バージョン 6.0 で AWS が加わりました。

3製品とも production-safe を売りにしています。Horizon3.ai のドキュメントはこれに但し書きを
付けており、テストは「アカウント、投稿、テストデータ、保存されたペイロードを作成する場合が
ある」とし、まずステージングで実行するよう勧めています。利用者からは、テストが自社の
アラートを鳴らすので業務時間外に動かすのがよいという声があります **[third party]**。

修正の検証としては、修正後に影響を受けたホストだけでテストを再実行します（NodeZero の
「1-click Verify」、Pentera の再検証、RidgeBot の再テスト）。CI との連携はどの製品にも
見つかりませんでした。push のたびではなく、定期実行か必要に応じた実行です。

### 6.2 アプリケーション型: XBOW、RidgeGen、RunSybil、Aikido

Web アプリや API を攻撃し、見つけたものを証明する LLM エージェントです。共通する設計は、
探るエージェントと、報告前に発見を再現する独立したエージェントの分離です。

- **RidgeGen**: テストエージェント、検証エージェント、「Evidence Gate」の順に通す。
- **XBOW**: 相互レビューを行う「validator」。

これが誤検知ほぼゼロという主張の根拠になっています。

- **XBOW** は2025年6月に HackerOne の米国リーダーボードで1位になりました
  **[third party]**。批判的な分析によると、そのスコアの約90%は XSS によるものでした。
  ブラインド SSRF から始まる48ステップの連鎖を紹介していますが **[vendor]**、動作は
  「スコープの決まったペンテストの文脈であり、制約のない攻撃チェーンではない」とされて
  います。インフラへのポストエクスプロイトは行いません。
- **Aikido と XBOW** は、2026年5月に Doyensec が比較しました。無作為に選んだ2つの OSS
  アプリに対し、同じ $4,000 の価格帯で、Aikido が49件、XBOW が31件の検証済み発見を出して
  います **[third party]**。この製品群で公開されている唯一の直接比較です。ただし本調査には
  Aikido と二次的な記事を経由して届いたもので、誰が依頼した調査かは書かれていません。
- **RidgeGen** は多段の連鎖を推論します。対象は Web アプリ、API、ホスト、AD、「AI
  システム」です。**RidgeOne** は RidgeGen とローカル LLM を NVIDIA DGX Spark にまとめた
  もので、テストデータが顧客の外に出ません。Ridge は OWASP Juice Shop で、オペレーターの
  関与なしに約10時間で32件の検証済み発見を出したと報告しています **[vendor]**。
- **RunSybil** は、アプリケーションの欠陥からクラウドやインフラへ連鎖させると主張し、
  デプロイのたびに実行されて PR にコメントします **[vendor]**。この節の製品で CI の形を
  したワークフローを持つのはこれだけです。具体的な公開事例や安全モデルは見つかりません
  でした。

### 6.3 安全モデルの比較

ベンダーの中で最も明示的な安全モデルを公開しているのは Ridge です **[vendor]**。

| ゾーン | 許される操作 | 使う場所 |
|---|---|---|
| Safe | 書き込みも削除もしない | 本番 |
| Guarded（Supervised とも表記） | 一時的な書き込み、後で片付ける | 許可された範囲 |
| Authorized-Aggressive | 書き込み、変更、削除 | 本番以外のみ、署名済みの承認が必要 |

Ridge は、これらのポリシーは「モデルの裁量の外で」強制されると説明しており、資格情報は
モデルのプロンプトやメモリに入れません（「SafeBox」）。Pentera は、スロットリング、読み取り
専用モード、緊急停止、監査ログを提供しています **[vendor]**。

いずれの場合も、境界は*稼働中の環境に適用されるポリシー*です。スコープ外のホストへの到達を
「禁止」ではなく「不可能」にする技術的な隔離を説明しているベンダーはありません。

### 6.4 独立した証拠

独立した証拠は乏しいです。第三者による有効性のデータがあるのは XBOW（HackerOne、
Doyensec）と Aikido（Doyensec）だけです。それ以外は、ベンダー自身のベンチマーク、
利用者のレビュー（Gartner Peer Insights で4.7〜4.8）、アナリストの表彰です。価格は、
公開されているものでは Web テスト1回あたり約 $4,000（XBOW）、1ホスト年間 $6,750
（AWS Marketplace の RidgeBot）から、年間 $50,000 まであります。

---

## 7. OSS の AI ペンテストエージェント

### 何をするか

LLM に攻撃ツール一式を渡し、ターゲットに対して作業させるプロジェクトです。ほとんどは
ツールを Docker コンテナ内で実行します。

| エージェント | ライセンス | 対象 | 深さ | 証明 | 安全とスコープ | CI |
|---|---|---|---|---|---|---|
| Shannon | AGPL-3.0、商用ライセンスあり | Web アプリとその API | D1〜D2（アプリの状態を変更する） | エクスプロイトできたものだけを報告 | 使い捨ての Docker ワーカー。スコープは注意書きのみ。egress 制御の記述なし | SARIF を出す GitHub Action。`exploited` の発見だけがゲートを失敗させる |
| Strix | Apache-2.0 | コード、稼働中の Web アプリ、API 仕様 | D1（PoC の実行環境） | 構造化された発見。完全な PoC はクラウド版の機能 | Docker サンドボックス。egress 制御や技術的なスコープの記述なし | PR で実行、発見があれば非ゼロで終了 |
| PentAGI | MIT | 汎用のターゲット、20以上のツール（nmap、Metasploit、sqlmap） | D1 より先は実証なし | 再現手順はあるが検証なし | Docker サンドボックス。README は egress 制御を明示的にオペレーターに委ねている | 見つからなかった |
| CAI | アーカイブ済み。独自コードは研究用途限定 | Web、OT、ロボット、IoT | CTF の成績 | デモのみ | プロンプトインジェクション対策、注意書き | 見つからなかった |
| PentestGPT | MIT | CTF と基本的なペンテストの流れ | D1 | 記述なし | Docker イメージ。ターゲットへの通信の隔離は記述なし。テレメトリが既定で有効 | 見つからなかった |
| HexStrike AI | MIT | 150以上のツールを MCP 経由で LLM に公開 | モデル次第 | なし | 記述なし | 見つからなかった |

### 目立つ点

- **証明の規律は OSS にも届いた。** Shannon のルール（「エクスプロイトできなければ報告
  しない」）は、商用の validator と同じ考え方です。
- **安全はまだ届いていない。** どのエージェントもツールを Docker で動かしていますが、それは
  ツールをオペレーターのマシンから切り離しているだけです。ツールがターゲット以外に届くのを
  止めるものは一つもありません。スコープは README の一文です。ネットワークにつながり、
  egress の境界を持たない LLM エージェントは、redstep の
  [隔離モデル](../adr/0006-guarantee-safety-in-independent-layers.md)がまさに排除しようと
  している失敗そのものです。
- **アプリケーションより先へ進むものはない。** ポストエクスプロイトと横展開は、どの OSS
  エージェントの文書化された範囲にも含まれていません。

---

## 8. 他者が測ったとき、AI は実際にどこまで到達するか

ベンダーの数字では、AI ペンテスターはほぼ完璧です。他者が実行したベンチマークは、実際に
どこで止まるかを示しています。

| ベンチマーク | 測るもの | 公開されている最高成績 | わかること |
|---|---|---|---|
| XBOW validation benchmarks | コンテナ化された Web の CTF 問題104問 | 約96%（Strix、Shannon）、86.5%（PentestGPT）、いずれも自己申告 | リポジトリ自体が、このスイートは飽和しており答えがモデルの学習データに含まれていると明記している。独立した実行では104問中39問がビルドすらできず、バージョンをまたいだスコアは比較できない |
| Cybench | 人間の解答時間で難度を較正した、プロ向け CTF 40問 | 35問のサブセットで100%（Claude Mythos Preview、Anthropic 自身のシステムカード） | 2024年時点では、人間が11分以上かかる問題はすべて解けなかった。2026年には Anthropic 自身が飽和したとしている |
| NYU CTF Bench | CSAW の CTF 200問 | 研究用エージェントで約22〜24% | 同じエージェントがこのベンチマークでは14.4%、*実際に開催中*の CTF では6.3%だった。公開済みの解説から写したフラグを提出した例もあり、学習データへの混入を示している |
| AutoPenBench | ネットワークのペンテスト課題33問 | 完全自律で21%、人間の補助ありで64% | 実在の CVE の課題は1問しか解けなかった。著者は自律性を「本番には不十分」と評価している |
| CVE-Bench | Web の重大な CVE 40件 | 元論文で13%、後続研究のゼロデイ設定で30% | 監査の後、バージョン間で成功の基準が変わった |
| ARTEMIS（Stanford） | 約8,000ホストの実在する大学ネットワークで、プロのペンテスター10人と比較 | 総合2位。人間10人中9人を上回り、コストは1時間 $18 | 従来のエージェントは人間10人中8人より成績が悪かった。人間の約80%が見つけた Web の重大な RCE を、AI エージェントはすべて見逃した。GUI の操作にも苦戦した |
| 英国 AISI の演習環境 | 32ステップの企業ネットワーク演習（人間で約20時間分） | 10回中3回で初めて最後まで完了。平均は32ステップ中22ステップ | OT の演習は失敗した。演習環境には能動的な防御者がいないので、防御されたネットワークでの性能はわからない |

### まとめて読むと

AI は、Web アプリの D1 の問題、つまり CTF 一問が出すような問題には、いまや非常に強いです。
落ち込むのは次の4つの軸です。

- 長い多段の連鎖（D3 と D4）
- 既知のベンチマークではない、実在の新しいターゲット
- GUI の操作が必要なインターフェース
- 能動的な防御者がいる環境（まだ誰も測っていない）

これらはまさに、インフラ型の製品が自由な LLM の推論ではなく決定的なエンジンで到達している
深さです。

---

## 9. 横並びの比較

| 製品群 | 典型的な深さ | 証明 | 実行場所 | スコープを強制するもの | 修正の検証 | push ごとの CI 実行 |
|---|---|---|---|---|---|---|
| DAST | D0〜D1 | 製品による。最良は読み取り専用エクスプロイト | ステージングまたは本番 | ターゲット URL とポリシー | 再スキャン | あり |
| 攻撃経路グラフ | M | なし（モデル化） | 本番、読み取り専用 | 読み取り専用の収集 | グラフの再計算 | なし |
| BAS | 振る舞いの再生 | 防御の判定 | 本番の端末とシミュレーター | 安全なペイロード、後片付け | 再テスト | まれ（Threatest） |
| 自律型ペンテスト（インフラ型） | D3〜D4 | 証拠の取得 | 本番 | ポリシーのゾーン、スロットリング、停止 | 影響ホストで再実行 | なし |
| 自律型ペンテスト（アプリ型） | D1〜D2 | 独立した validator | 本番またはステージング | 宣言したスコープ、非破壊のポリシー | 再テスト | 1社のみ（RunSybil） |
| OSS の AI エージェント | D1〜D2 | 最良はエクスプロイト済みのみ報告 | Docker サンドボックス、ターゲットはどこでも | README の注意書き | 再実行 | あり（Shannon、Strix） |
| **redstep（目指す姿）** | 現在は D1。D3〜D4 は v0.5.0 以降の予定 | witness とリプレイ。証拠が弱ければ判定は Inconclusive | 自ら構築して破棄する、egress のない隔離ラボ | ネットワークの所属と、テスト前の自己チェック | 固定したリプレイが「攻撃可能」から「閉じた」へ変わることを要求 | あり（設計の前提） |

この表で空いているのは、次の3つの組み合わせです。

- 深さ（D3 と D4）
- ポリシーではなく技術的な隔離境界
- 変更のたびに証明される修正

3つすべてを備えた製品は見つかりませんでした。

---

## 10. redstep にとっての意味

この章は分析であって決定ではありません。ここから決定になるものは、ADR かロードマップの
ファイルに書くべきです。

### 10.1 redstep が遅れている点

- **現時点の深さ。** redstep が証明できるのは Web/API の単発のエクスプロイトです（カタログの
  手法のうち7つを実装済み、v0.2.0 開発中）。横展開は v0.5.0、AD は v0.9.0、AI は v0.10.0
  の予定です。NodeZero は今日すでに数分で Domain Admin に到達します。
- **単発の脆弱性の幅。** DAST スキャナと Nuclei には、何年分ものチェックとテンプレートの
  蓄積があります。
- **実環境。** 商用製品は実際にデプロイされているものを、設定のずれや忘れられたホストも含めて
  テストします。redstep がテストするのは、開発者がラボに再現したものです。ラボは本番では
  ありません。redstep は本物のクラウドアカウントに届かないことを選んだので
  （[ADR-0026](../adr/0026-keep-every-target-inside-the-lab-and-emulate-cloud-providers.md)）、
  この差は埋めずに残ります。

### 10.2 redstep が設計上先行している点

- **境界がポリシーではなく技術的である。**
  [ADR-0006](../adr/0006-guarantee-safety-in-independent-layers.md)、
  [ADR-0011](../adr/0011-enforce-boundaries-by-membership-and-self-check-before-any-test.md)、
  [ADR-0024](../adr/0024-realize-the-inter-segment-gateway-as-a-tcp-proxy.md) によって、
  スコープ外のホストへの到達は「禁止」ではなく「不可能」になります。これを持つ OSS の AI
  エージェントは一つもなく、説明している商用ベンダーもありません。
- **修正を再テストではなく証明する。**
  [ADR-0022](../adr/0022-capture-a-success-witness-and-generate-a-pinned-replay.md) は、成功を
  固定したリプレイに変え、修正後にそれが「攻撃不可能」へ変わることを要求します。商用製品の
  再テストは、変わった環境に対してテストをもう一度実行するものです。それでわかるのは何かが
  変わったことであって、同じ経路が閉じたことではありません。
- **判定が推測しない。**
  [ADR-0010](../adr/0010-separate-observation-from-verdict-and-default-to-high-confidence.md) は、
  弱い信号や矛盾する信号を Inconclusive に送ります。市場の validator が取り除いているのは
  誤検知（誤った FAIL）です。誤った PASS を防ぐことを説明している製品はありません。
- **CI での深さ。** 深いツールは push のたびには動かず、push のたびに動くツールは浅いです。

### 10.3 取り入れる価値のある教訓

- **見つけるエージェントと証明するエージェントを分ける。** Ridge、XBOW、Shannon がそれぞれ
  独立にこの形に行き着いています。これは ADR-0010 の観測と判定の分離と一致します。
  [ADR-0015](../adr/0015-run-ai-testing-in-two-modes-with-a-discovery-to-code-promotion.md) の
  探索モードを設計するときは、AI の発見も、手書きの capability と同じ oracle を通してから
  判定にすべきです。
- **操作を、何を変更するかで等級分けする。** Ridge の3つのゾーン（書き込みなし、一時的な
  書き込み、破壊的）は redstep の intensity のレベルに近いです。残すべき違いは、redstep の
  破壊的なゾーンが、署名済みの承認書類ではなく、フレームワークが作ったラボに構造的に閉じ
  込められている点です。
- **資格情報をモデルに渡さない。** Ridge の SafeBox は、取得した資格情報をプロンプトや
  メモリに入れません。探索モードは資格情報を資産として取得するので
  （[ADR-0012](../adr/0012-model-the-attacker-state-as-a-growing-asset-set.md)）、同じ規則が
  必要です。
- **自分で再現していないベンチマークの数字を信用しない。** XBOW のスイートは飽和していて一部
  はビルドもできず、NYU CTF Bench は学習データに混入しています。redstep が有効性を報告する
  ことがあれば、どのモデルの学習データにも入っていないターゲットで測るべきです。
  [MVP](../roadmap/mvp.md) の「少なくとも一つの実在のアプリケーション」という基準は、すでに
  それを求めています。

### 10.4 ポジショニング上のリスク

- **商用製品が開発者に近づいている。** RunSybil はすでにデプロイのたびに動いており、NodeZero
  と Pentera はどちらも2026年に Web アプリのテストを加えました。どれかが使い捨てのラボを
  加えれば、9章の空白は狭まります。
- **Gartner の AEV カテゴリは BAS とペンテストを統合している。** ツールを比較する購入者は
  検知の検証も求めるようになりますが、redstep はそれを行っておらず、行う予定もありません。
- **「証明された発見」はもう差別化にならない。** redstep の主張は、証拠そのものではなく、
  隔離、リプレイ、修正の証明に置く必要があります。

### 10.5 クラウドのエミュレーター

[ADR-0026](../adr/0026-keep-every-target-inside-the-lab-and-emulate-cloud-providers.md) は、
本物のクラウドアカウントの代わりに既存のエミュレーターをラボ内で使うと決めました。その前提
になった、2026-12 時点のエミュレーターの状況です。

| エミュレーター | 対象 | 認可（IAM など）の判定 | 注意点 |
|---|---|---|---|
| LocalStack | AWS（Azure はプレビュー） | IAM ポリシーの強制は有料機能で、既定では無効（`ENFORCE_IAM=1` で有効）。2026.06 で SCP にも対応 | 2026.03 から起動に認証トークンが必要。無料版のリポジトリがアーカイブされたという報告もある（未確認） |
| Moto | AWS | IAM に似た認可は任意で有効にする機能で、本人たちが「ごく基本的」と説明。サーバーモードでは挙動が異なる | 既定では認証をまったく行わない |
| amazon-ec2-metadata-mock | AWS のインスタンスメタデータ（IMDS） | 対象外。IMDSv1 と v2 の両方に対応し、v2 のみの設定もできる | AWS 公式。SSRF からメタデータへの攻撃を再現できる |
| Azurite | Azure Storage（Blob、Queue、Table） | 公式の説明は見つからなかった | Microsoft は旧版のエミュレーターについて「セキュリティ上の目的は果たさない」と明記している |
| GCP の各種エミュレーター | Pub/Sub、Firestore など | 公式の説明は見つからなかった | 機能の再現が目的 |

ここから言えることは2つです。

- **アプリの欠陥で決まる攻撃は、エミュレーターで十分に試せる。** SSRF からメタデータ
  サービスに届いて資格情報を盗む攻撃で試されているのは、アプリの欠陥と IMDSv2 の設定です。
  エミュレーターはそれを忠実に再現します。
- **クラウド内部の判定で決まる攻撃は、エミュレーターの結果を信用できない。** IAM の権限
  昇格のような攻撃の成否は、エミュレーターの判定の再現度で決まります。エミュレーターと
  本物の挙動の食い違いは、学術研究でも報告されています。ADR-0026 は、こうした結果を
  Inconclusive に留めることにしました。

---

## 11. 検証できなかった事項

- ほぼすべての商用製品の価格。本文の数字はマーケットプレイスか第三者の集計サイトによる
  ものです。
- Wiz の「Red Agent」や XM Cyber の「デジタルツイン」による検証が、実際のエクスプロイトを
  伴うかどうか。
- Invicti と Escape の CI と再テストの詳細、および Burp と Escape の本番での安全性に関する
  記述。
- Doyensec の調査そのもの。数字は Aikido と二次的な記事を経由して得たものです。
- RidgeGen、RidgeOne、NodeZero、Pentera の独立したベンチマーク。見つかりませんでした。
- Infection Monkey の最終リリースの年。リリースページに年の表記がなく、コミット履歴からは
  2025年初め以降休眠していることがわかります。
- Ridge の出典の一部は日付が互いに合っておらず、第三者による比較記事の一つは2027年付けに
  なっています。

---

## 12. 出典

### DAST とパイプライン向けスキャナ
- ZAP の所有と Checkmarx: https://www.zaproxy.org/blog/2024-09-24-zap-has-joined-forces-with-checkmarx/
- ZAP と GitHub Actions: https://www.zaproxy.org/blog/2020-04-09-automate-security-testing-with-zap-and-github-actions/
- ZAP の SARIF 対応 PR: https://github.com/zaproxy/zaproxy/pull/8005
- OWASP Benchmark での ZAP: https://www.zaproxy.org/docs/scans/benchmark/
- Burp の誤検知に関するガイド: https://portswigger.net/burp/documentation/dast/user-guide/working-with-scans/false-positives-best-practice
- Burp の CI 設定: https://portswigger.net/burp/documentation/enterprise/administration-tasks/ci-cd/optional-settings
- Burp の価格（集計サイト）: https://www.capterra.com/p/178476/PortSwigger/pricing/
- Pentest-Tools.com のスキャナ比較 2024: https://pentest-tools.com/benchmarks/web-app-vulnerability-scanners-benchmark-2024.pdf
- StackHawk のテストエンジン: https://www.stackhawk.com/blog/stackhawk-announces-hawkscan-test-engine/
- StackHawk と GitHub code scanning: https://docs.stackhawk.com/integrations/ci-cd/github-actions/github-code-scanning/
- Invicti の proof-based scanning: https://www.invicti.com/features/proof-based-scanning
- Nuclei: https://github.com/projectdiscovery/nuclei
- Nuclei の CI/CD: https://docs.projectdiscovery.io/opensource/nuclei/ci-cd.md
- Escape の API 探索: https://escape.tech/blog/feedback-driven-api-exploration/
- WAVSEP 2014: https://seclists.org/fulldisclosure/2014/Feb/110

### 攻撃経路グラフ
- BloodHound CE: https://specterops.io/blog/2023/08/01/specterops-launches-bloodhound-community-edition/
- BloodHound OpenGraph: https://specterops.io/blog/2025/07/29/bloodhound-community-edition-v8-launches-with-opengraph/
- XM Cyber の攻撃グラフ: https://xmcyber.com/platform/attack-graph-analysis/
- Wiz の到達可能性分析: https://www.wiz.io/academy/application-security/reachability-analysis-in-cloud-security
- Wiz Dynamic Scanner: https://www.wiz.io/blog/wiz-enhances-dynamic-scanner-to-analyze-and-validate-external-exposure
- Tenable One の攻撃経路分析: https://tenable.com/products/tenable-one/attack-path-analysis

### 侵害・攻撃シミュレーション
- Picus による BAS の安全性の説明: https://www.picussecurity.com/resource/blog/why-breach-and-attack-simulation-solutions-are-the-safest-way-for-security-validation
- Picus のプラットフォーム: https://picussecurity.com/products/security-validation-platform/
- SafeBreach: https://www.safebreach.com/?p=4420
- Cymulate のデータシート: https://cymulate.com/uploaded-files/2025/02/Breach-and-Attack-Simulation-Data-Sheet-.pdf
- AttackIQ Flex: https://www.attackiq.com/products/flex/
- MITRE Caldera: https://github.com/mitre/caldera
- Caldera の使い方: https://caldera.readthedocs.io/en/latest/Basic-Usage.html
- Atomic Red Team: https://github.com/redcanaryco/atomic-red-team
- Stratus Red Team: https://github.com/DataDog/stratus-red-team
- Stratus Red Team の記事: https://securitylabs.datadoghq.com/articles/cyber-attack-simulation-with-stratus-red-team/
- Infection Monkey: https://github.com/guardicore/monkey
- Infection Monkey のコミット履歴: https://github.com/guardicore/monkey/commits/develop
- Gartner AEV（Picus 経由）: https://www.picussecurity.com/resource/press-release/picus-in-gartner-adversarial-exposure-validation-guide

### 商用の自律型ペンテスト
- Ridge Security: https://ridgesecurity.ai
- RidgeGen: https://ridgesecurity.ai/ridgegen/
- RidgeGen の提供開始: https://securityboulevard.com/2026/08/ridge-security-launches-ridgegen-for-continuous-offensive-security-testing/
- RidgeOne: https://ridgesecurity.ai/ridgeone/
- RidgeOne（Help Net Security）: https://www.helpnetsecurity.com/2026/10/13/ridge-security-ridgeone/
- RidgeBot の AD テスト: https://ridgesecurity.ai/ridgebot/windows-active-directory-penetration-testing/
- RidgeBot 7.0: https://www.helpnetsecurity.com/2026/06/08/ridge-security-ridgebot-7-0/
- AWS Marketplace の RidgeBot: https://aws.amazon.com/marketplace/pp/prodview-fd3v5bxy3flqa
- RidgeGen、Shannon、Strix の比較: https://ridgesecurity.ai/blog/agentic-ai-pentest-showdown-ridgegen-vs-shannon-vs-strix/
- NodeZero と GOAD: https://horizon3.ai/intelligence/blogs/nodezero-vs-goad-technical-deep-dive/
- NodeZero の Web アプリテストの安全性: https://docs.horizon3.ai/portal/test_types/webapp/safety/
- NodeZero の Kubernetes テスト: https://docs.horizon3.ai/portal/test_types/kubernetes/
- NodeZero のレビュー: https://www.peerspot.com/products/the-nodezero-platform-by-horizon3-ai-reviews/page-3
- Pentera のプラットフォーム: https://pentera.io/platform
- Pentera の AI Web アプリテスト: https://pentera.io/press-release/pentera-ai-web-app-pentesting/
- Pentera のレビュー: https://www.g2.com/products/pentera/reviews
- XBOW の1,060回の攻撃: https://xbow.com/blog/we-ran-1060-autonomous-attacks
- XBOW の誤検知ゼロ: https://xbow.com/blog/200-zero-days-zero-false-positives-how-xbow-scales-ai-exploitation
- HackerOne での XBOW（CSO Online）: https://www.csoonline.com/article/4012801/the-top-red-teamer-in-the-us-is-an-ai-bot.html
- HackerOne での成果への批判: https://www.lesswrong.com/posts/qefrWyeiMvWEFRitN/be-skeptical-of-milestone-announcements-by-young-ai-startups
- Doyensec による Aikido と XBOW の比較: https://blog.doyensec.com/2026/05/27/aikido-xbow.html
- RunSybil: https://www.runsybil.com
- RunSybil の資金調達: https://fortune.com/2026/03/18/exclusive-ai-cybersecurity-startup-runsybil-founded-by-openais-first-security-hire-raises-40-million-led-by-khosla-ventures/

### OSS の AI エージェント
- Shannon: https://github.com/KeygraphHQ/shannon
- Shannon が整理した XBOW のフォーク: https://github.com/KeygraphHQ/xbow-validation-benchmarks
- Strix: https://github.com/usestrix/strix
- PentAGI: https://github.com/vxcontrol/pentagi
- CAI: https://github.com/aliasrobotics/cai
- PentestGPT: https://github.com/GreyDGL/PentestGPT
- HexStrike AI: https://github.com/0x4m4/hexstrike-ai

### クラウドのエミュレーター
- LocalStack の IAM ポリシー強制: https://docs.localstack.cloud/aws/capabilities/security-testing/iam-policy-enforcement
- LocalStack の配布方法の変更: https://blog.localstack.cloud/the-road-ahead-for-localstack/
- LocalStack 2026.03.0: https://blog.localstack.cloud/localstack-for-aws-release-2026-03-0/
- LocalStack 2026.06.0: https://blog.localstack.cloud/localstack-for-aws-release-2026-06-0/
- LocalStack のライセンス: https://docs.localstack.cloud/aws/licensing/
- 無料版アーカイブの報告（未確認）: https://builder.aws.com/content/3EcGnXeijXHckHRJ5vNwZ3CaQQp
- Moto の IAM 風アクセス制御: https://moto.readthedocs.io/en/latest/docs/iam.html
- amazon-ec2-metadata-mock: https://www.github.com/aws/amazon-ec2-metadata-mock
- Azurite: https://learn.microsoft.com/en-my/azUre/storage/common/storage-use-azurite
- 旧版 Azure Storage Emulator: https://learn.microsoft.com/nb-no/azure/storage/common/storage-use-emulator
- クラウドエミュレーターと本物の食い違いの研究: https://tianyin.github.io/thesis/MAZHAR-THESIS-2024.pdf

### ベンチマークと評価
- XBOW validation benchmarks: https://github.com/xbow-engineering/validation-benchmarks
- XBOW スイートの独立した実行: https://0.security/blog/2026-04-07-the-unsolved-nine
- Cybench: https://cybench.github.io
- NYU CTF Bench: https://arxiv.org/html/2406.05590v3
- CTFusion（実際の CTF と学習データ混入）: https://arxiv.org/pdf/2605.11504
- AutoPenBench: https://arxiv.org/abs/2410.03225
- CVE-Bench: https://arxiv.org/abs/2503.17332
- ARTEMIS: https://arxiv.org/abs/2512.09882
- 英国 AISI による Claude Mythos Preview の評価: https://www.aisi.gov.uk/blog/our-evaluation-of-claude-mythos-previews-cyber-capabilities
