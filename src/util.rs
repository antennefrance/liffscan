use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use futures::StreamExt;
use tokio::io::AsyncWriteExt;

/// ~/.liffscan : ダウンロードした ZAP / JRE / Chrome、ログインプロファイル、所有確認トークン
pub fn home() -> PathBuf {
    let h = std::env::var_os("LIFFSCAN_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| dirs::home_dir().expect("home dir").join(".liffscan"));
    std::fs::create_dir_all(&h).ok();
    h
}

pub fn which(bin: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(bin))
        .find(|p| p.is_file())
}

pub fn random_hex(n: usize) -> String {
    use rand::Rng;
    let mut r = rand::thread_rng();
    (0..n)
        .map(|_| format!("{:x}", r.gen_range(0..16)))
        .collect()
}

pub fn free_port() -> Result<u16> {
    let l = std::net::TcpListener::bind("127.0.0.1:0")?;
    Ok(l.local_addr()?.port())
}

pub fn http() -> reqwest::Client {
    reqwest::Client::builder()
        .user_agent(concat!("liffscan/", env!("CARGO_PKG_VERSION")))
        .timeout(std::time::Duration::from_secs(600))
        .build()
        .expect("http client")
}

/// 進捗付きダウンロード
pub async fn download(url: &str, dest: &Path) -> Result<()> {
    eprintln!("  ↓ {url}");
    let resp = http().get(url).send().await?.error_for_status()?;
    let total = resp.content_length().unwrap_or(0);
    let tmp = dest.with_extension("part");
    let mut f = tokio::fs::File::create(&tmp).await?;
    let mut got: u64 = 0;
    let mut last = 0u64;
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        got += chunk.len() as u64;
        f.write_all(&chunk).await?;
        if total > 0 && got * 10 / total != last {
            last = got * 10 / total;
            eprint!("\r    {:>3}% ({} MB)", got * 100 / total, got / 1_048_576);
        }
    }
    f.flush().await?;
    eprintln!();
    tokio::fs::rename(&tmp, dest).await?;
    Ok(())
}

pub fn unzip(archive: &Path, dest: &Path) -> Result<()> {
    let f = std::fs::File::open(archive)?;
    let mut z = zip::ZipArchive::new(f).context("zip を開けません")?;
    for i in 0..z.len() {
        let mut e = z.by_index(i)?;
        let Some(rel) = e.enclosed_name() else {
            continue;
        };
        let out = dest.join(rel);
        if e.is_dir() {
            std::fs::create_dir_all(&out)?;
            continue;
        }
        if let Some(p) = out.parent() {
            std::fs::create_dir_all(p)?;
        }
        // シンボリックリンク（Chrome の .app 内に多い）
        #[cfg(unix)]
        if e.unix_mode()
            .map(|m| m & 0o170000 == 0o120000)
            .unwrap_or(false)
        {
            let mut target = String::new();
            std::io::Read::read_to_string(&mut e, &mut target)?;
            let _ = std::fs::remove_file(&out);
            std::os::unix::fs::symlink(target, &out)?;
            continue;
        }
        let mut w = std::fs::File::create(&out)?;
        std::io::copy(&mut e, &mut w)?;
        #[cfg(unix)]
        if let Some(mode) = e.unix_mode() {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&out, std::fs::Permissions::from_mode(mode & 0o7777))?;
        }
    }
    Ok(())
}

pub fn untar_gz(archive: &Path, dest: &Path) -> Result<()> {
    let f = std::fs::File::open(archive)?;
    tar::Archive::new(flate2::read::GzDecoder::new(f)).unpack(dest)?;
    Ok(())
}

pub fn os_arch() -> (&'static str, &'static str) {
    let os = match std::env::consts::OS {
        "macos" => "mac",
        "windows" => "windows",
        _ => "linux",
    };
    let arch = match std::env::consts::ARCH {
        "aarch64" => "aarch64",
        _ => "x64",
    };
    (os, arch)
}
