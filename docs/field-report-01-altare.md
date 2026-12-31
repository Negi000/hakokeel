# hakokeel 実戦記録 #1：Altare サンドボックスで Supabase Core と Hermes を常駐させる

> 開始：2026-12-25、最終観測：2026-12-31（約5日17時間、再起動0回）。接続先・鍵・トークン等の非公開情報は含めていません。
> 数値はすべて当日、実機で測ったものです。測っていないことは「未検証」と書いています。

## 一文でいうと

Docker も systemd も無い制限サンドボックス（Altare、proot 環境）で、hakokeel 0.6.2 を使って
Supabase Core（PostgreSQL＋PostgREST＋GoTrue）と Hermes Agent v1.1.1 を同じデーモン配下に並べ、
4サービス全て running・再起動0回で常駐を開始しました。

## 環境

| 項目 | 値 |
|---|---|
| ホスト | Altare サンドボックス（Portland、proot 擬似 root、systemd 無し、PID 1 は自分のものではない） |
| OS | Ubuntu 24.04.5 |
| 割り当て | メモリ 4GiB（cgroup 上限で確認）／CPU 125%／ディスク 30GiB |
| hakokeel | 0.6.2 |
| PostgreSQL | 16.16（Ubuntu パッケージ） |
| GoTrue（Auth） | v2.200.0 |
| Hermes Agent | v1.1.1（Python 3.14.9） |

## やったこと

1. `hakokeel supabase up` で DB・Auth・REST の3サービスを起動（終了コード0）。
   Auth マイグレーションは適用済み状態、pgvector 有効化まで確認。
2. SQL で検証：テストテーブルを作成し、1行書き込んで読み戻し。
3. REST と Auth の疎通を、ゲートウェイ経由と直接接続の両方で確認。
   テスト行の JSON が返り、Auth の health は GoTrue v2.200.0 を返しました。
4. Hermes を公式インストーラで導入し、`hermes doctor` を通過。
   gateway は systemd サービスにせず、`hakokeel run hermes-gateway --restart always` で登録。
5. 最終確認：`hakokeel status` で4サービス全て running、再起動は全件0回。
   Supabase は途中で止めていません。

## 数字（2026-12-25 17:41頃の実測）

| サービス | 実 RSS（ps） |
|---|---|
| hermes-gateway（本体） | 約424 MiB |
| supabase-auth | 約32.8 MiB |
| supabase-rest（PostgREST） | 約29.0 MiB |
| supabase-db（PostgreSQL 本体） | 約24.4 MiB＋子プロセス群 |

- cgroup のメモリ表示は約3.12GiB／4GiBでしたが、内訳は実使用（anon）約425MiB、
  残りの大半はインストール時のページキャッシュ（約2.44GiB、回収可能）です。
  表示だけ見ると「ほぼ満杯」に見えるので、内訳まで見る必要があります。
- ディスク実使用：Hermes 一式 約2.9GB、hakokeel の状態・データは合計 約100MB。
  30GiB 割り当てに対して余裕があります。
- Hermes の常駐メモリは事前見積もり（約250MB）より大きく、約424MiBでした。
  小さい箱に載せる場合はこの実測値で見積もるのが安全です。

## 詰まった所（正直に）

- **箱に前提ツールが無かった。** 初期状態では python3／node／curl／git が全て無く、
  apt で curl・git・ca-certificates を入れる所から始まりました。
  並行して apt を再実行した際に dpkg ロック競合で失敗し、一時的に証明書ファイル不在で
  curl がエラーになりました。先行 apt の完了後に解消。手順書には
  「apt は1本ずつ、完了を待ってから次へ」と書くべき所です。
- **hakokeel の RSS 表示は実 RSS より小さく出ます。** Supabase 3サービスの合計表示は
  6.7MiB でしたが、ps の実 RSS は共有分を重複計算して約150MiB規模でした。
  表示の定義（どのプロセスを数えているか）を明記しないと、使う人が容量見積もりを誤ります。
  これは今後の改善候補です。
- **`df` は箱の割り当てを表示しません。** ホスト側の overlay が見えるため、
  ディスク残量は割り当てと実使用の差で自分で計算する必要があります。
- **geteuid 判定の懸念は実機で解消しました。** proot は euid を0に偽装するため、
  「root 判定で pgdata の置き場所を切り替える分岐が誤作動するのでは」という指摘がありましたが、
  この環境では `supabase up` が最後まで通りました。ただし検証したのはこの1環境だけです。

## まだ言えないこと（未検証）

- **長期常駐の実績はまだありません。** 今日始めたばかりで、再起動回数0回は
  「約20分間落ちなかった」という意味でしかありません。1週間の観測が次の記録です。
- Hermes はプラットフォーム未接続・APIキー未設定の常駐です。
  実際にモデルを呼ぶ負荷でのメモリ・CPU は未測定です。
- Supabase 側は Core（DB・Auth・REST）のみです。Storage／Realtime／Edge Functions は無く、
  本家 Supabase の完全互換ではありません。
- 外部公開（トンネル等）はしていません。待受は localhost のみです。
- 検証したディストリビューションは Ubuntu 24.04 のみです。

## 観測記録（2026-12-25〜12-31）

開始日と最終観測の数字を記録します。

| 日付 | 稼働日数 | 再起動回数（4件合計） | Hermes 実 RSS | cgroup anon | 備考 |
|---|---|---|---|---|---|
| 2026-12-25 | 0（開始日） | 0 | 約424 MiB | 約425 MiB | 開始。APIキー未設定 |
| 2026-12-31 | 5 | 0 | 約290 MiB（MEM TREE） | 約394.1 MiB | 最終観測。無料Bolts枯渇で自然終了予定 |

わざと1サービスを落として自動復帰するか（クラッシュ復帰の実測）は、
最終観測時点では未実施です。

## 2026-12-31 最終観測（開始から約5日17時間）

無料Boltsの枯渇による自然終了を前に、読み取りのみで最終数字を確保した。課金・割り当て変更・再起動は行っていない。

- hakokeel 0.6.3。Proxyはlocalhostでlistening（2 routes）。
- 4サービス全てrunning、再起動回数は全件0。
  - hermes-gateway：uptime 136h47m、MEM(TREE) 290.0 MiB
  - supabase-auth：uptime 137h5m、MEM(TREE) 10.8 MiB
  - supabase-db：uptime 137h5m、MEM(TREE) 1.9 MiB
  - supabase-rest：uptime 137h5m、MEM(TREE) 92.0 MiB
- cgroup memory.currentは597,012,480 bytes（約569.4 MiB）／割当4 GiB。内訳はanon約394.1 MiB、file約39.0 MiB、kernel約133.9 MiB。
- ディスク実使用は~/.hermes 2,781,652,980 bytes、~/.hakokeel 59,798,757 bytes、/var/lib/hakokeel 43,911,645 bytes、合計約2.89 GB。
- 12月25日の開始から約5日17時間、再起動なしで連続稼働した。常駐先はGN34へ移設済みで、Altare側は無料Boltsが尽きた時点で自然終了とする（2026-12-28方針決定）。
