//! ブラウザの用意（システムの Chrome → 無ければ Chrome for Testing を自動ダウンロード）、
//! ZAP 経由での起動、LINE ログイン待ち、トークン取得、画面巡回
use std::collections::{BTreeSet, VecDeque};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use chromiumoxide::browser::{Browser, BrowserConfig};
use chromiumoxide::Page;
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::AsyncBufReadExt;
use url::Url;

use crate::{scope, util};

const IPHONE_UA: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1";

/// 押さないボタン・リンクの文言（破壊的操作・課金・送信）
const DANGER: &str = r"(?i)削除|退会|解約|購入|決済|支払|送信|確定|申込|注文する|ログアウト|delete|remove|pay|purchase|checkout|submit|logout|sign ?out|unsubscribe";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Tokens {
    pub id_token: Option<String>,
    pub access_token: Option<String>,
    pub sub: Option<String>,
}

pub fn system_chrome() -> Option<PathBuf> {
    let cands: &[&str] = match std::env::consts::OS {
        "macos" => &[
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        ],
        "windows" => &[r"C:\Program Files\Google\Chrome\Application\chrome.exe"],
        _ => &[],
    };
    cands
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_file())
        .or_else(|| {
            [
                "google-chrome",
                "google-chrome-stable",
                "chromium",
                "chromium-browser",
            ]
            .iter()
            .find_map(|b| util::which(b))
        })
}

fn cft_platform() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => "mac-arm64",
        ("macos", _) => "mac-x64",
        ("windows", _) => "win64",
        _ => "linux64",
    }
}

fn find_cft() -> Option<PathBuf> {
    let base = util::home().join("chrome");
    let p = cft_platform();
    let cands = [
        base.join(format!(
            "chrome-{p}/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing"
        )),
        base.join(format!("chrome-{p}/chrome")),
        base.join(format!("chrome-{p}/chrome.exe")),
    ];
    cands.into_iter().find(|p| p.is_file())
}

/// Chrome を探し、無ければ Chrome for Testing をダウンロードする
pub async fn ensure_chrome(force_cft: bool) -> Result<PathBuf> {
    if !force_cft {
        if let Some(p) = system_chrome() {
            return Ok(p);
        }
    }
    if let Some(p) = find_cft() {
        return Ok(p);
    }
    eprintln!("• Chrome for Testing をダウンロードします");
    let idx: Value = util::http()
        .get("https://googlechromelabs.github.io/chrome-for-testing/last-known-good-versions-with-downloads.json")
        .send()
        .await?
        .json()
        .await?;
    let url = idx["channels"]["Stable"]["downloads"]["chrome"]
        .as_array()
        .and_then(|a| a.iter().find(|d| d["platform"] == cft_platform()))
        .and_then(|d| d["url"].as_str())
        .ok_or_else(|| anyhow!("Chrome for Testing の URL が見つかりません"))?
        .to_string();
    let tmp = util::home().join("chrome.zip");
    util::download(&url, &tmp).await?;
    util::unzip(&tmp, &util::home().join("chrome"))?;
    std::fs::remove_file(&tmp).ok();
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("xattr")
            .args(["-cr"])
            .arg(util::home().join("chrome"))
            .status();
    }
    find_cft().ok_or_else(|| anyhow!("Chrome for Testing の展開に失敗しました"))
}

pub struct Session {
    pub browser: Browser,
    pub page: Page,
    handler: tokio::task::JoinHandle<()>,
    /// 通信が落ち着いたと見なす無通信時間（ミリ秒）。再巡回では長くする
    pub settle_ms: u64,
}

impl Session {
    pub async fn launch(chrome: PathBuf, proxy: &str, headless: bool) -> Result<Self> {
        let profile = util::home().join("profile");
        std::fs::create_dir_all(&profile)?;
        let mut b = BrowserConfig::builder()
            .chrome_executable(chrome)
            .user_data_dir(profile)
            .window_size(430, 932)
            .args(vec![
                format!("--proxy-server={proxy}"),
                "--proxy-bypass-list=<-loopback>".to_string(), // localhost も ZAP を通す
                "--ignore-certificate-errors".to_string(),      // ZAP の証明書をこのブラウザだけで許可
                format!("--user-agent={IPHONE_UA}"),
                "--no-first-run".to_string(),
                // Chrome 自身のバックグラウンド通信（Google への問い合わせ）を止め、記録を対象アプリだけにする
                "--disable-background-networking".to_string(),
                "--disable-component-update".to_string(),
                "--disable-sync".to_string(),
                "--no-pings".to_string(),
                "--disable-features=OptimizationHints,MediaRouter,Translate,AutofillServerCommunication".to_string(),
                "--no-default-browser-check".to_string(),
            ]);
        if !headless {
            b = b.with_head();
        }
        // Linux の CI コンテナでは Chrome のサンドボックスが使えないことが多い
        if std::env::var_os("CI").is_some() && std::env::consts::OS == "linux" {
            b = b.no_sandbox();
        }
        let (browser, mut handler) = Browser::launch(b.build().map_err(|e| anyhow!(e))?)
            .await
            .context("ブラウザを起動できません")?;
        // 新しい Chrome が送る未知の CDP イベントでエラーになっても、ループは止めない
        let handler = tokio::spawn(async move { while let Some(_r) = handler.next().await {} });
        let page = browser.new_page("about:blank").await?;
        Ok(Self {
            browser,
            page,
            handler,
            settle_ms: 1000,
        })
    }

    pub async fn close(mut self) {
        let _ = self.browser.close().await;
        let _ = self.browser.wait().await;
        self.handler.abort();
    }

    pub async fn goto(&self, url: &str) -> Result<()> {
        let _ = tokio::time::timeout(Duration::from_secs(30), self.page.goto(url)).await;
        self.settle().await;
        Ok(())
    }

    /// 読み込み完了を待ち、さらに通信が落ち着くまで待つ（SPA の API 呼び出しを取りこぼさない）
    pub async fn settle(&self) {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(15) {
            if self.eval("document.readyState").await.as_str() == Some("complete") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        // 直近 1 秒間に新しいリソース取得が無くなるまで（最大 8 秒）
        let mut last = -1i64;
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(8) {
            tokio::time::sleep(Duration::from_millis(self.settle_ms)).await;
            let n = self
                .eval("performance.getEntriesByType('resource').length")
                .await
                .as_i64()
                .unwrap_or(0);
            if n == last {
                break;
            }
            last = n;
        }
    }

    /// ブラウザへの問い合わせは必ず時間制限付きにする（応答が無いと永久に待ってしまうため）
    pub async fn eval(&self, js: &str) -> Value {
        match tokio::time::timeout(Duration::from_secs(10), self.page.evaluate(js)).await {
            Ok(Ok(r)) => r.into_value::<Value>().unwrap_or(Value::Null),
            _ => Value::Null,
        }
    }

    pub async fn current_url(&self) -> String {
        match tokio::time::timeout(Duration::from_secs(5), self.page.url()).await {
            Ok(Ok(Some(u))) => u,
            _ => String::new(),
        }
    }

    /// window.liff と LIFF SDK の保存領域（LIFF_STORE:*）の両方からトークンを読む
    pub async fn tokens(&self) -> Tokens {
        let v = self
            .eval(
                r#"(() => {
  const out = {id_token:null, access_token:null, sub:null};
  try { if (window.liff) {
    out.id_token = liff.getIDToken && liff.getIDToken();
    out.access_token = liff.getAccessToken && liff.getAccessToken();
    const d = liff.getDecodedIDToken && liff.getDecodedIDToken(); if (d) out.sub = d.sub;
  } } catch (e) {}
  for (const st of [localStorage, sessionStorage]) { try {
    for (let i = 0; i < st.length; i++) { const k = st.key(i);
      if (!k || !k.startsWith('LIFF_STORE:')) continue;
      const v = st.getItem(k);
      if (/IDToken$/.test(k) && !/decoded/i.test(k)) out.id_token = out.id_token || v;
      if (/accessToken$/.test(k)) out.access_token = out.access_token || v;
      if (/decodedIDToken$/.test(k)) { try { out.sub = out.sub || JSON.parse(v).sub } catch (e) {} }
    } } catch (e) {} }
  if (!out.sub && out.id_token) { try {
    out.sub = JSON.parse(atob(out.id_token.split('.')[1].replace(/-/g,'+').replace(/_/g,'/'))).sub } catch (e) {} }
  return out; })()"#,
            )
            .await;
        serde_json::from_value(v).unwrap_or_default()
    }

    /// LINE ログイン完了を待つ: トークンが取れて自社ページに戻ったら完了。Enter でも先へ進める。
    pub async fn wait_login(&self, liff_url: &str, timeout: Duration) -> Result<(Tokens, Url)> {
        self.goto(liff_url).await?;
        eprintln!("• ブラウザで LINE ログインを完了してください（テスト用アカウント推奨）。");
        eprintln!("  ログインが済むと自動で先へ進みます。進まない場合は Enter を押してください。");
        let start = Instant::now();
        let mut stdin = tokio::io::BufReader::new(tokio::io::stdin()).lines();
        // 標準入力が閉じている（CI、/dev/null、パイプ）なら Enter は来ない。EOF を Enter と誤認しない
        let mut stdin_open = true;
        loop {
            let url = self.current_url().await;
            if std::env::var_os("LIFFSCAN_DEBUG_LOGIN").is_some() {
                eprintln!("  [debug] url={url} tokens={:?}", self.tokens().await);
                eprintln!("  [debug] page={}", self.eval("JSON.stringify({liff: typeof window.liff, ready: document.readyState, body: (document.body && document.body.innerText || '').slice(0, 120), keys: Object.keys(localStorage)})").await);
            }
            let parsed = Url::parse(&url).ok();
            let on_app = parsed
                .as_ref()
                .map(|u| (u.scheme() == "https" || u.scheme() == "http") && !scope::is_line_corp(u))
                .unwrap_or(false);
            if on_app {
                let t = self.tokens().await;
                if t.id_token.is_some() || t.access_token.is_some() {
                    eprintln!(
                        "  ✓ ログインを確認しました（{}）",
                        parsed.as_ref().unwrap().host_str().unwrap_or("")
                    );
                    return Ok((t, parsed.unwrap()));
                }
            }
            if start.elapsed() > timeout {
                return Err(anyhow!("ログイン待ちがタイムアウトしました"));
            }
            if !stdin_open {
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                line = stdin.next_line() => match line {
                    Ok(Some(_)) if on_app => {
                        eprintln!("  → Enter が押されたので現在のページで続行します（トークン未取得）");
                        return Ok((self.tokens().await, parsed.unwrap()));
                    }
                    Ok(Some(_)) => eprintln!("  まだミニアプリのページに戻っていません。ログインを完了してください"),
                    _ => stdin_open = false,
                }
            }
        }
    }

    /// 自社オリジン内のリンクを辿り、各画面の安全なボタンを押して通信を ZAP に記録させる
    pub async fn crawl(
        &self,
        start: &Url,
        extra: &[String],
        max_pages: usize,
    ) -> Result<Vec<String>> {
        let origin = start.origin().ascii_serialization();
        let mut queue: VecDeque<String> = VecDeque::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        queue.push_back(start.to_string());
        for p in extra {
            if let Ok(u) = start.join(p) {
                queue.push_back(u.to_string());
            }
        }
        let js_links = format!(
            r#"(() => {{ const re = new RegExp({danger:?});
  return [...document.querySelectorAll('a[href]')]
    .filter(a => !re.test((a.textContent||'') + ' ' + a.getAttribute('href')))
    .map(a => a.href).filter(h => h.startsWith({origin:?})).map(h => h.split('#')[0]); }})()"#,
            danger = DANGER.trim_start_matches("(?i)"),
            origin = origin
        );
        let js_click = format!(
            r#"(async () => {{ const re = new RegExp({danger:?}, 'i'); let n = 0;
  const els = [...document.querySelectorAll('button, [role=button], input[type=button]')].slice(0, 15);
  for (const el of els) {{
    const label = (el.textContent || el.value || el.getAttribute('aria-label') || '');
    if (re.test(label) || el.closest('form[method=post i]')) continue;
    try {{ el.click(); n++; await new Promise(r => setTimeout(r, 600)); }} catch (e) {{}}
  }}
  return n; }})()"#,
            danger = DANGER.trim_start_matches("(?i)")
        );
        while let Some(u) = queue.pop_front() {
            if seen.len() >= max_pages || !seen.insert(u.clone()) {
                continue;
            }
            eprintln!("  巡回: {u}");
            self.goto(&u).await?;
            if let Some(links) = self.eval(&js_links).await.as_array() {
                for l in links.iter().filter_map(|v| v.as_str()) {
                    if !seen.contains(l) {
                        queue.push_back(l.to_string());
                    }
                }
            }
            let _ = self.eval(&js_click).await;
            self.settle().await;
        }
        Ok(seen.into_iter().collect())
    }
}
