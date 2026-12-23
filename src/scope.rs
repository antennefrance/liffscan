//! スキャン範囲の制御。LINE 社のドメインはソースコードに固定で除外する（設定では変えられない）。
use anyhow::{bail, Result};
use regex::Regex;
use url::Url;

pub const LINE_EXCLUDES: &[&str] = &[
    r"https?://([a-z0-9-]+\.)*line\.me(:\d+)?/.*",
    r"https?://([a-z0-9-]+\.)*line-scdn\.net(:\d+)?/.*",
    r"https?://([a-z0-9-]+\.)*line-apps\.com(:\d+)?/.*",
    r"https?://([a-z0-9-]+\.)*line\.naver\.jp(:\d+)?/.*",
    r"https?://([a-z0-9-]+\.)*linecorp\.com(:\d+)?/.*",
    r"https?://([a-z0-9-]+\.)*lycorp\.co\.jp(:\d+)?/.*",
];

#[derive(Clone, Debug)]
pub struct Scope {
    include_re: Vec<Regex>,
    exclude_re: Vec<Regex>,
}

pub fn is_line_corp(u: &Url) -> bool {
    let s = format!("{}://{}/", u.scheme(), u.host_str().unwrap_or(""));
    LINE_EXCLUDES
        .iter()
        .any(|p| Regex::new(&format!("^{p}$")).unwrap().is_match(&s))
}

/// localhost やテスト用ドメイン（所有確認を省略してよいもの）
pub fn is_local(u: &Url) -> bool {
    let h = u.host_str().unwrap_or("");
    h == "localhost"
        || h == "host.docker.internal"
        || h.starts_with("127.")
        || h == "[::1]"
        || h.ends_with(".localhost")
        || h.ends_with(".test")
}

pub fn origin_regex(u: &Url) -> String {
    let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
    format!(
        "{}://{}{}/.*",
        regex::escape(u.scheme()),
        regex::escape(u.host_str().unwrap_or("")),
        regex::escape(&port)
    )
}

impl Scope {
    pub fn new(include: Vec<String>) -> Result<Self> {
        let mut include_re = vec![];
        for p in &include {
            let re = Regex::new(&format!("^(?:{p})$"))?;
            for probe in [
                "https://api.line.me/x",
                "https://access.line.me/x",
                "https://liff.line.me/x",
                "https://static.line-scdn.net/x",
            ] {
                if re.is_match(probe) {
                    bail!("スコープ {p} に LINE 社のドメインが含まれています。LINE 社のサーバーは診断できません");
                }
            }
            include_re.push(re);
        }
        let exclude_re = LINE_EXCLUDES
            .iter()
            .map(|p| Regex::new(&format!("^{p}$")).unwrap())
            .collect();
        Ok(Self {
            include_re,
            exclude_re,
        })
    }

    pub fn contains(&self, url: &str) -> bool {
        !self.exclude_re.iter().any(|r| r.is_match(url))
            && self.include_re.iter().any(|r| r.is_match(url))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_domains_are_never_in_scope() {
        assert!(Scope::new(vec![r".*".into()]).is_err());
        assert!(Scope::new(vec![r"https://.*\.line\.me/.*".into()]).is_err());
        let s = Scope::new(vec![r"https://app\.example\.com/.*".into()]).unwrap();
        assert!(s.contains("https://app.example.com/api/me"));
        assert!(!s.contains("https://api.line.me/v2/profile"));
        assert!(!s.contains("https://evil.example.com/"));
    }

    #[test]
    fn local_detection() {
        assert!(is_local(&Url::parse("http://localhost:9000/").unwrap()));
        assert!(is_local(&Url::parse("https://shop.test/").unwrap()));
        assert!(!is_local(&Url::parse("https://example.com/").unwrap()));
        assert!(is_line_corp(
            &Url::parse("https://miniapp.line.me/123").unwrap()
        ));
    }
}
