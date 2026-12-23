mod authtest;
mod browser;
mod detect;
mod report;
mod scope;
mod util;
mod verify;
mod zap;

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use url::Url;

use crate::authtest::Verdict;
use crate::detect::Pattern;
use crate::zap::{Zap, ZapMode};

const BANNER: &str = "liffscan — LINE ミニアプリ / LIFF 脆弱性診断
  自分が所有する、または診断の許可を得たアプリにだけ使ってください。
  LINE 社のサーバー（*.line.me など）は常に診断対象外です。";

#[derive(Parser)]
#[command(
    name = "liffscan",
    version,
    about = "LINE ミニアプリ / LIFF の脆弱性診断（ZAP + LINE 認証なりすまし検査、環境は自動構築）"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// LIFF URL を指定して診断する（環境の用意 → ログイン → 巡回 → 判別 → 認証テスト → ZAP → レポート）
    Scan(ScanArgs),
    /// 必要な環境（ZAP / Java / Chrome / Docker）の状態を確認する
    Doctor,
    /// 必要なもの（ZAP、Java、Chrome）を事前にダウンロードする
    Setup {
        /// Docker があっても ZAP をローカルに用意する
        #[arg(long)]
        local: bool,
    },
    /// 所有確認ファイルの内容を表示し、置かれているか確認する
    Verify {
        /// 確認するオリジン（例: https://app.example.com）
        origins: Vec<String>,
    },
    /// 保存したログイン状態（ブラウザプロファイル）を消す
    Logout,
}

#[derive(clap::Args)]
struct ScanArgs {
    /// LIFF / LINE ミニアプリの URL（https://miniapp.line.me/<liffId>、liff.line.me、エンドポイント URL のいずれも可）
    url: String,
    /// 追加の API オリジン（自動検出に加えて対象にする）
    #[arg(long = "api")]
    api: Vec<String>,
    /// 追加で巡回するパス（LIFF URL からの相対）
    #[arg(long = "page")]
    pages: Vec<String>,
    /// 巡回する最大ページ数
    #[arg(long, default_value_t = 25)]
    max_pages: usize,
    /// アクティブスキャン（SQLi/XSS などの攻撃的な検査）も行う。所有確認済みのオリジンのみ。ステージングで使うこと
    #[arg(long)]
    active: bool,
    /// アクティブスキャンの上限時間（分）
    #[arg(long, default_value_t = 30)]
    active_mins: u32,
    /// 「他人」役の userId（自分の2つ目のテストアカウント）
    #[arg(long, env = "LIFFSCAN_OTHER_USER_ID")]
    other_user_id: Option<String>,
    /// 自分が管理する別 LIFF チャネルで取得したトークン（aud / client_id 検証の確認用）
    #[arg(long, env = "LIFFSCAN_FOREIGN_TOKEN", hide_env_values = true)]
    foreign_token: Option<String>,
    /// 認証方式の自動判別を上書きする
    #[arg(long, value_enum)]
    pattern: Option<Pattern>,
    /// ZAP の起動方法
    #[arg(long, value_enum, default_value_t = ZapMode::Auto)]
    zap: ZapMode,
    /// 起動済みの ZAP を使う（例: http://127.0.0.1:8080、API キーは ZAP_API_KEY）
    #[arg(long)]
    zap_url: Option<String>,
    /// ブラウザを表示しない（ログイン済みプロファイルがある場合や CI 向け）
    #[arg(long)]
    headless: bool,
    /// システムの Chrome ではなく Chrome for Testing を使う
    #[arg(long)]
    cft: bool,
    /// ログイン待ちの上限（秒）
    #[arg(long, default_value_t = 600)]
    login_timeout: u64,
    /// 出力先（既定: ./liffscan-report-<日時>）
    #[arg(long, short)]
    out: Option<PathBuf>,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    // Ctrl+C でも SIGTERM でも run() を打ち切る。打ち切られた run() の中の Zap / Browser は
    // drop されるので、ZAP コンテナ・プロセスとブラウザが確実に止まる
    let res = tokio::select! {
        r = run(cli) => r,
        _ = shutdown_signal() => { eprintln!("\n中断しました。ZAP とブラウザを停止します。"); Ok(130) }
    };
    match res {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("エラー: {e:#}");
            std::process::exit(2);
        }
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn run(cli: Cli) -> Result<i32> {
    match cli.cmd {
        Cmd::Scan(a) => scan(a).await,
        Cmd::Doctor => doctor().await,
        Cmd::Setup { local } => {
            if local || !zap::docker_ok() {
                zap::ensure_local_install().await?;
            } else {
                eprintln!("• Docker イメージ {} を取得します", zap::ZAP_IMAGE);
                std::process::Command::new("docker")
                    .args(["pull", zap::ZAP_IMAGE])
                    .status()?;
            }
            browser::ensure_chrome(false).await?;
            eprintln!("準備完了");
            Ok(0)
        }
        Cmd::Verify { origins } => {
            println!("{}", verify::instructions(&origins));
            let mut ok = true;
            for (o, st) in verify::check_all(&origins).await {
                println!("{o}: {st:?}");
                ok &= st.ok();
            }
            Ok(if ok { 0 } else { 1 })
        }
        Cmd::Logout => {
            let p = util::home().join("profile");
            if p.exists() {
                std::fs::remove_dir_all(&p)?;
            }
            eprintln!("ログイン状態を削除しました");
            Ok(0)
        }
    }
}

async fn doctor() -> Result<i32> {
    let line = |ok: bool, name: &str, detail: String| {
        println!("{} {name}: {detail}", if ok { "✅" } else { "－" })
    };
    println!(
        "liffscan {}  (ホーム: {})",
        env!("CARGO_PKG_VERSION"),
        util::home().display()
    );
    let d = zap::docker_ok();
    line(
        d,
        "Docker",
        if d {
            "利用可能（ZAP はコンテナで起動）".into()
        } else {
            "なし（ZAP は Java ごと自動ダウンロードして起動）".into()
        },
    );
    let local = util::home()
        .join(format!("zap-{}", zap::ZAP_VERSION))
        .exists();
    line(
        local,
        "ZAP（ローカル）",
        if local {
            "ダウンロード済み".into()
        } else {
            "未取得（必要時に自動取得）".into()
        },
    );
    let ch = browser::system_chrome();
    line(
        ch.is_some(),
        "Chrome",
        ch.map(|p| p.display().to_string())
            .unwrap_or_else(|| "なし（Chrome for Testing を自動取得）".into()),
    );
    let prof = util::home().join("profile").exists();
    line(
        prof,
        "ログイン状態",
        if prof {
            "保存あり（liffscan logout で削除）".into()
        } else {
            "なし".into()
        },
    );
    line(true, "所有確認トークン", verify::expected_line());
    Ok(0)
}

/// Docker 版 ZAP からはホストの localhost が見えないので host.docker.internal に置き換える
fn rewrite_local_for_docker(u: &str, in_docker: bool) -> String {
    if !in_docker {
        return u.to_string();
    }
    match Url::parse(u) {
        Ok(mut x) if matches!(x.host_str(), Some("localhost") | Some("127.0.0.1")) => {
            let _ = x.set_host(Some("host.docker.internal"));
            x.to_string()
        }
        _ => u.to_string(),
    }
}

async fn scan(a: ScanArgs) -> Result<i32> {
    eprintln!("{BANNER}\n");
    let started = chrono::Local::now();
    let out = a.out.clone().unwrap_or_else(|| {
        PathBuf::from(format!(
            "liffscan-report-{}",
            started.format("%Y%m%d-%H%M%S")
        ))
    });
    std::fs::create_dir_all(&out)?;

    let input = Url::parse(&a.url)?;
    if !matches!(input.scheme(), "http" | "https") {
        bail!("http(s) の URL を指定してください");
    }

    // 1. 環境
    eprintln!("[1/7] 環境を用意しています");
    let zap = Zap::start(a.zap, a.zap_url.clone(), &out).await?;
    zap.exclude_line_corp().await?;
    let chrome = browser::ensure_chrome(a.cft).await?;
    let liff_url = rewrite_local_for_docker(&a.url, zap.in_docker);

    // 2. ログイン
    eprintln!("[2/7] ブラウザを起動します（ZAP 経由）");
    let sess = browser::Session::launch(chrome, &zap.proxy_url(), a.headless).await?;
    let (mut tokens, landed) = sess
        .wait_login(&liff_url, Duration::from_secs(a.login_timeout))
        .await?;
    let app_origin = landed.origin().ascii_serialization();
    if scope::is_line_corp(&landed) {
        bail!("ミニアプリ本体のページに到達できませんでした（{landed}）");
    }

    // 3. 巡回
    eprintln!("[3/7] 画面を巡回して通信を記録します");
    let mut sess = sess;
    let mut pages = sess.crawl(&landed, &a.pages, a.max_pages).await?;
    let fresh = sess.tokens().await;
    if fresh.id_token.is_some() || fresh.access_token.is_some() {
        tokens = fresh;
    }

    // 4. 判別
    eprintln!("[4/7] LINE 認証の実装方式を判別します");
    let mut messages = zap.messages().await?;
    if detect::detect(&messages, &tokens, &app_origin).pattern == Pattern::Unknown {
        // 読み込みの遅いアプリ向けに、待ち時間を延ばしてもう一度巡回する
        eprintln!("  認証付きの通信が見つからないため、待ち時間を延ばして再巡回します");
        sess.settle_ms = 3000;
        let more = sess.crawl(&landed, &a.pages, a.max_pages).await?;
        pages.extend(
            more.into_iter()
                .filter(|p| !pages.contains(p))
                .collect::<Vec<_>>(),
        );
        let fresh = sess.tokens().await;
        if fresh.id_token.is_some() || fresh.access_token.is_some() {
            tokens = fresh;
        }
        messages = zap.messages().await?;
    }
    sess.close().await;
    if std::env::var_os("LIFFSCAN_DEBUG").is_some() {
        eprintln!("  [debug] tokens for detection: {tokens:?}");
        for m in &messages {
            if let Some(r) = detect::parse_message(m) {
                eprintln!(
                    "  [debug] {} {} → {} auth={:?}",
                    r.method,
                    r.url,
                    r.status,
                    r.header("authorization")
                        .map(|s| s.chars().take(20).collect::<String>())
                );
            }
        }
    }
    let mut det = detect::detect(&messages, &tokens, &app_origin);
    for api in &a.api {
        let u = Url::parse(&rewrite_local_for_docker(api, zap.in_docker))?;
        let o = u.origin().ascii_serialization();
        if !det.api_origins.contains(&o) {
            det.api_origins.push(o);
        }
    }
    if let Some(p) = a.pattern {
        det.evidence
            .push(format!("--pattern で {} を指定", p.label()));
        det.pattern = p;
    }
    eprintln!("  判定: {}", det.pattern.label());
    for e in &det.evidence {
        eprintln!("   - {e}");
    }
    let origins: Vec<String> = det
        .api_origins
        .iter()
        .filter(|o| {
            Url::parse(o)
                .map(|u| !scope::is_line_corp(&u))
                .unwrap_or(false)
        })
        .cloned()
        .collect();
    let include: Vec<String> = origins
        .iter()
        .filter_map(|o| Url::parse(o).ok())
        .map(|u| scope::origin_regex(&u))
        .collect();
    let sc = scope::Scope::new(include.clone())?;
    let ctx_id = zap.setup_context("liffscan", &include).await?;

    // 5. 所有確認
    eprintln!("[5/7] 所有確認");
    let ownership = verify::check_all(&origins).await;
    for (o, st) in &ownership {
        let m = match st {
            verify::Status::Local => "ローカル（確認不要）".to_string(),
            verify::Status::Verified => "確認済み".to_string(),
            verify::Status::NotVerified(m) => format!("未確認 — {m}"),
        };
        eprintln!("  {o}: {m}");
    }
    let unverified: Vec<String> = ownership
        .iter()
        .filter(|(_, s)| !s.ok())
        .map(|(o, _)| o.clone())
        .collect();
    if !unverified.is_empty() {
        eprintln!("\n{}", verify::instructions(&unverified));
        eprintln!("  未確認のオリジンにはパッシブ診断（記録した通信の検査）だけを行います。\n");
    }

    // 6. 認証テスト
    eprintln!("[6/7] LINE 認証のなりすまし検査");
    let mut findings = vec![];
    if let Some(p) = &det.probe {
        let origin = Url::parse(&p.req.url)?.origin().ascii_serialization();
        if !sc.contains(&p.req.url) {
            eprintln!("  代表リクエストがスコープ外のため省略");
        } else if !ownership.get(&origin).map(|s| s.ok()).unwrap_or(false) {
            eprintln!("  {origin} が所有確認されていないため省略");
        } else if let Some(mut t) = authtest::Tester::new(&zap.proxy_url(), &det, &tokens)? {
            t.run(a.other_user_id.as_deref(), a.foreign_token.as_deref())
                .await?;
            findings = t.findings;
            // ZAP 自身のスキャンにも正規の認証を付ける（記録された値をそのまま使う）
            if let Some((h, _)) = &p.auth_header {
                if let Some(v) = p.req.header(h) {
                    zap.set_auth_header(h, v).await?;
                }
            }
        }
    } else {
        eprintln!(
            "  代表リクエストが見つからないため省略（--page で API を呼ぶ画面を追加してください）"
        );
        if det.pattern == Pattern::UserId {
            findings.push(authtest::Finding {
                test: "認証方式".into(),
                verdict: Verdict::Vulnerable,
                severity: "critical",
                detail: "userId のみで利用者を識別".into(),
                status: None,
            });
        }
    }

    // 7. ZAP
    eprintln!("[7/7] ZAP スキャン");
    zap.wait_passive().await?;
    let mut did_active = false;
    if a.active {
        for o in &origins {
            if ownership.get(o).map(|s| s.ok()).unwrap_or(false) {
                zap.active_scan(&format!("{o}/"), &ctx_id, a.active_mins)
                    .await?;
                did_active = true;
            } else {
                eprintln!("  {o} は所有確認されていないためアクティブスキャンを省略");
            }
        }
        zap.wait_passive().await?;
    } else {
        eprintln!("  パッシブのみ（攻撃的な検査は --active で有効化。ステージング推奨）");
    }
    let mut alerts = vec![];
    for o in &origins {
        alerts.extend(zap.alerts(o).await?);
    }
    let summary = report::summarize_alerts(&alerts);
    if let Err(e) = zap
        .html_report("liffscan", "zap-report.html", &origins)
        .await
    {
        eprintln!("  ZAP の HTML レポート生成に失敗: {e}");
    }

    let rep = report::Report {
        tool: "liffscan",
        version: env!("CARGO_PKG_VERSION"),
        started_at: started.to_rfc3339(),
        liff_url: &a.url,
        app_origin: &app_origin,
        pages: &pages,
        detected: &det,
        ownership: &ownership,
        auth_findings: &findings,
        zap_alerts: summary.clone(),
        active_scan: did_active,
    };
    report::write(&out, &rep)?;
    drop(zap);

    let vul = findings
        .iter()
        .filter(|f| f.verdict == Verdict::Vulnerable)
        .count();
    let high = summary.iter().filter(|s| s.risk == "High").count();
    eprintln!("\n結果: LINE 認証の脆弱性 {vul} 件 / ZAP High {high} 種");
    eprintln!("レポート: {}", out.join("report.md").display());
    Ok(if vul > 0 || high > 0 { 1 } else { 0 })
}
