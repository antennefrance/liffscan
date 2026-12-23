//! ZAP の自動起動（Docker → 手元の ZAP → JRE+ZAP を自動ダウンロード）と API クライアント
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use serde_json::Value;

use crate::util;

pub const ZAP_VERSION: &str = "2.16.1";
pub const ZAP_IMAGE: &str = "zaproxy/zap-stable:2.16.1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum ZapMode {
    /// Docker があれば Docker、無ければローカル（自動ダウンロード）
    Auto,
    Docker,
    Local,
}

enum Proc {
    Docker(String),
    Child(Child),
    External,
}

pub struct Zap {
    pub base: String,
    pub key: String,
    pub port: u16,
    /// ZAP から見た「レポートの出力先」
    pub report_dir_in_zap: String,
    /// Docker のとき true（ZAP からホストへは host.docker.internal で届く）
    pub in_docker: bool,
    proc: Proc,
    http: reqwest::Client,
}

impl Drop for Zap {
    fn drop(&mut self) {
        match &mut self.proc {
            Proc::Docker(name) => {
                let _ = Command::new("docker")
                    .args(["rm", "-f", name])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            Proc::Child(c) => {
                let _ = c.kill();
                let _ = c.wait();
            }
            Proc::External => {}
        }
    }
}

/// Docker が使えるか。デーモンが固まっていると `docker info` が返らないので 15 秒で打ち切る
pub fn docker_ok() -> bool {
    if util::which("docker").is_none() {
        return false;
    }
    let Ok(mut child) = Command::new("docker")
        .args(["info", "--format", "{{.ServerVersion}}"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let start = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(s)) => return s.success(),
            Ok(None) if start.elapsed() < Duration::from_secs(15) => {
                std::thread::sleep(Duration::from_millis(200))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                eprintln!("  Docker が応答しないため、ZAP はローカルで起動します");
                return false;
            }
        }
    }
}

fn zap_dir() -> PathBuf {
    util::home().join(format!("zap-{ZAP_VERSION}"))
}
fn jre_dir() -> PathBuf {
    util::home().join("jre17")
}

fn find_java() -> Option<PathBuf> {
    // 自前で落とした JRE を優先
    let base = jre_dir();
    if let Ok(rd) = std::fs::read_dir(&base) {
        for e in rd.flatten() {
            for rel in ["Contents/Home/bin/java", "bin/java", "bin/java.exe"] {
                let p = e.path().join(rel);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    None
}

fn find_zap_jar() -> Option<PathBuf> {
    let p = zap_dir()
        .join(format!("ZAP_{ZAP_VERSION}"))
        .join(format!("zap-{ZAP_VERSION}.jar"));
    p.is_file().then_some(p)
}

/// JRE 17 と ZAP クロスプラットフォーム版を ~/.liffscan に用意する
pub async fn ensure_local_install() -> Result<(PathBuf, PathBuf)> {
    let java = match find_java() {
        Some(j) => j,
        None => {
            eprintln!("• Java ランタイム（Eclipse Temurin 17）をダウンロードします");
            let (os, arch) = util::os_arch();
            let ext = if os == "windows" { "zip" } else { "tar.gz" };
            let url = format!("https://api.adoptium.net/v3/binary/latest/17/ga/{os}/{arch}/jre/hotspot/normal/eclipse?project=jdk");
            let tmp = util::home().join(format!("jre17.{ext}"));
            util::download(&url, &tmp).await?;
            std::fs::create_dir_all(jre_dir())?;
            if ext == "zip" {
                util::unzip(&tmp, &jre_dir())?
            } else {
                util::untar_gz(&tmp, &jre_dir())?
            }
            std::fs::remove_file(&tmp).ok();
            find_java().ok_or_else(|| anyhow!("JRE の展開に失敗しました"))?
        }
    };
    let jar = match find_zap_jar() {
        Some(j) => j,
        None => {
            eprintln!("• ZAP {ZAP_VERSION} をダウンロードします");
            let url = format!("https://github.com/zaproxy/zaproxy/releases/download/v{ZAP_VERSION}/ZAP_{ZAP_VERSION}_Crossplatform.zip");
            let tmp = util::home().join("zap.zip");
            util::download(&url, &tmp).await?;
            util::unzip(&tmp, &zap_dir())?;
            std::fs::remove_file(&tmp).ok();
            find_zap_jar().ok_or_else(|| anyhow!("ZAP の展開に失敗しました"))?
        }
    };
    Ok((java, jar))
}

impl Zap {
    pub async fn start(mode: ZapMode, external: Option<String>, out_dir: &Path) -> Result<Self> {
        let key = util::random_hex(32);
        if let Some(url) = external {
            let key = std::env::var("ZAP_API_KEY").unwrap_or_default();
            let port = url::Url::parse(&url)?.port().unwrap_or(8080);
            let z = Self::new(
                url,
                key,
                port,
                out_dir.display().to_string(),
                false,
                Proc::External,
            );
            z.wait_ready().await?;
            return Ok(z);
        }
        let port = util::free_port()?;
        let use_docker = match mode {
            ZapMode::Docker => true,
            ZapMode::Local => false,
            ZapMode::Auto => docker_ok(),
        };
        let z = if use_docker {
            if !docker_ok() {
                bail!("Docker が起動していません");
            }
            let name = format!("liffscan-zap-{port}");
            eprintln!("• ZAP を Docker で起動します（{ZAP_IMAGE}）");
            std::fs::create_dir_all(out_dir)?;
            let out_abs = std::fs::canonicalize(out_dir)?;
            let mut cmd = Command::new("docker");
            // ZAP は自分の待受ポート宛て以外を「プロキシ転送」として扱うので、内外で同じポート番号にする
            cmd.args([
                "run",
                "-d",
                "--rm",
                "--name",
                &name,
                "-p",
                &format!("127.0.0.1:{port}:{port}"),
            ]);
            // Docker Desktop（Mac / Windows）は host.docker.internal を自前で解決する。上書きすると届かなくなることがある
            if std::env::consts::OS == "linux" {
                cmd.args(["--add-host", "host.docker.internal:host-gateway"]);
            }
            let st = cmd
                .args(["-v", &format!("{}:/zap/wrk", out_abs.display())])
                .args([
                    ZAP_IMAGE,
                    "zap.sh",
                    "-daemon",
                    "-host",
                    "0.0.0.0",
                    "-port",
                    &port.to_string(),
                ])
                .args(["-config", &format!("api.key={key}")])
                .args([
                    "-config",
                    "api.addrs.addr.name=.*",
                    "-config",
                    "api.addrs.addr.regex=true",
                ])
                .stdout(Stdio::null())
                .status()
                .context("docker run に失敗")?;
            if !st.success() {
                bail!("ZAP コンテナを起動できませんでした（docker pull {ZAP_IMAGE} を確認してください）");
            }
            Self::new(
                format!("http://127.0.0.1:{port}"),
                key,
                port,
                "/zap/wrk".into(),
                true,
                Proc::Docker(name),
            )
        } else {
            let (java, jar) = ensure_local_install().await?;
            eprintln!("• ZAP をローカルで起動します");
            let zap_home = util::home().join("zap-home");
            std::fs::create_dir_all(&zap_home)?;
            let log = std::fs::File::create(util::home().join("zap.log"))?;
            let child = Command::new(java)
                .arg("-Xmx2g")
                .arg("-jar")
                .arg(&jar)
                .current_dir(jar.parent().unwrap())
                .args([
                    "-daemon",
                    "-host",
                    "127.0.0.1",
                    "-port",
                    &port.to_string(),
                    "-dir",
                ])
                .arg(&zap_home)
                .args(["-config", &format!("api.key={key}")])
                .stdout(log.try_clone()?)
                .stderr(log)
                .spawn()
                .context("ZAP を起動できません")?;
            std::fs::create_dir_all(out_dir)?;
            let out_abs = std::fs::canonicalize(out_dir)?;
            Self::new(
                format!("http://127.0.0.1:{port}"),
                key,
                port,
                out_abs.display().to_string(),
                false,
                Proc::Child(child),
            )
        };
        z.wait_ready().await?;
        Ok(z)
    }

    fn new(
        base: String,
        key: String,
        port: u16,
        report_dir_in_zap: String,
        in_docker: bool,
        proc: Proc,
    ) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .build()
            .unwrap();
        Self {
            base,
            key,
            port,
            report_dir_in_zap,
            in_docker,
            proc,
            http,
        }
    }

    async fn wait_ready(&self) -> Result<()> {
        eprint!("  ZAP の起動を待っています");
        for _ in 0..120 {
            if let Ok(v) = self.call("core/view/version", &[]).await {
                eprintln!(" → ZAP {}", v["version"].as_str().unwrap_or("?"));
                return Ok(());
            }
            eprint!(".");
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        bail!("ZAP が 4 分以内に起動しませんでした")
    }

    pub fn proxy_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    pub async fn call(&self, path: &str, params: &[(&str, &str)]) -> Result<Value> {
        let mut q: Vec<(&str, &str)> = params.to_vec();
        q.push(("apikey", &self.key));
        let r = self
            .http
            .get(format!("{}/JSON/{}/", self.base, path))
            .query(&q)
            .send()
            .await?;
        let status = r.status();
        let v: Value = r.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            bail!("ZAP API {path}: {status} {v}");
        }
        Ok(v)
    }

    /// LINE 社への通信は ZAP に記録させない
    pub async fn exclude_line_corp(&self) -> Result<()> {
        for ex in crate::scope::LINE_EXCLUDES {
            self.call("core/action/excludeFromProxy", &[("regex", ex)])
                .await?;
        }
        Ok(())
    }

    pub async fn setup_context(&self, ctx: &str, include: &[String]) -> Result<String> {
        let _ = self
            .call("context/action/removeContext", &[("contextName", ctx)])
            .await;
        self.call("context/action/newContext", &[("contextName", ctx)])
            .await?;
        for rx in include {
            self.call(
                "context/action/includeInContext",
                &[("contextName", ctx), ("regex", rx)],
            )
            .await?;
        }
        for ex in crate::scope::LINE_EXCLUDES {
            self.call(
                "context/action/excludeFromContext",
                &[("contextName", ctx), ("regex", ex)],
            )
            .await?;
        }
        let v = self
            .call("context/view/context", &[("contextName", ctx)])
            .await?;
        Ok(v["context"]["id"].as_str().unwrap_or("1").to_string())
    }

    /// ZAP 自身のスキャン（Active/Spider/Fuzzer/Manual/AJAX/Forced browse）にだけ認証ヘッダーを付ける。
    /// Proxy(1) を含めると認証テストの偽造トークンまで正規トークンに書き換わるので含めない。
    pub async fn set_auth_header(&self, header: &str, value: &str) -> Result<()> {
        let desc = "liffscan-auth";
        let _ = self
            .call("replacer/action/removeRule", &[("description", desc)])
            .await;
        self.call(
            "replacer/action/addRule",
            &[
                ("description", desc),
                ("enabled", "true"),
                ("matchType", "REQ_HEADER"),
                ("matchRegex", "false"),
                ("matchString", header),
                ("replacement", value),
                ("initiators", "2,3,4,6,10,11"),
            ],
        )
        .await?;
        Ok(())
    }

    pub async fn wait_passive(&self) -> Result<()> {
        loop {
            let v = self.call("pscan/view/recordsToScan", &[]).await?;
            if v["recordsToScan"].as_str().unwrap_or("0") == "0" {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    pub async fn messages(&self) -> Result<Vec<Value>> {
        let v = self
            .call("core/view/messages", &[("start", "0"), ("count", "5000")])
            .await?;
        Ok(v["messages"].as_array().cloned().unwrap_or_default())
    }

    pub async fn active_scan(&self, target: &str, ctx_id: &str, max_mins: u32) -> Result<()> {
        self.call(
            "ascan/action/setOptionMaxScanDurationInMins",
            &[("Integer", &max_mins.to_string())],
        )
        .await?;
        // スキャン対象を ZAP のサイトツリーに確実に載せる
        let _ = self
            .call(
                "core/action/accessUrl",
                &[("url", target), ("followRedirects", "true")],
            )
            .await;
        let v = self
            .call(
                "ascan/action/scan",
                &[
                    ("url", target),
                    ("recurse", "true"),
                    ("inScopeOnly", "false"),
                    ("contextId", ctx_id),
                ],
            )
            .await?;
        let id = v["scan"].as_str().unwrap_or("0").to_string();
        let mut last = String::new();
        loop {
            let s = self.call("ascan/view/status", &[("scanId", &id)]).await?;
            let p = s["status"].as_str().unwrap_or("100").to_string();
            if p != last {
                eprint!("\r  アクティブスキャン {target}: {p}%   ");
                last = p.clone();
            }
            if p == "100" {
                eprintln!();
                return Ok(());
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }

    pub async fn alerts(&self, baseurl: &str) -> Result<Vec<Value>> {
        let v = self
            .call(
                "core/view/alerts",
                &[("baseurl", baseurl), ("start", "0"), ("count", "10000")],
            )
            .await?;
        Ok(v["alerts"].as_array().cloned().unwrap_or_default())
    }

    pub async fn html_report(&self, ctx: &str, file: &str, sites: &[String]) -> Result<()> {
        self.call(
            "reports/action/generate",
            &[
                ("title", "liffscan report"),
                ("template", "traditional-html"),
                ("contexts", ctx),
                ("sites", &sites.join("|")),
                ("reportDir", &self.report_dir_in_zap),
                ("reportFileName", file),
            ],
        )
        .await?;
        Ok(())
    }
}
