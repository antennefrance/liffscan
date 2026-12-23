//! 所有確認。改ざん系テストとアクティブスキャンは、対象オリジンに確認ファイルが置かれている場合だけ実行する。
//!   https://<対象>/.well-known/liffscan-verify.txt  に  liffscan-verify=<トークン>  を置く
use std::collections::BTreeMap;

use url::Url;

use crate::{scope, util};

pub const PATH: &str = "/.well-known/liffscan-verify.txt";

pub fn token() -> String {
    let p = util::home().join("verify-token");
    if let Ok(t) = std::fs::read_to_string(&p) {
        if t.trim().len() >= 32 {
            return t.trim().to_string();
        }
    }
    let t = util::random_hex(40);
    std::fs::write(&p, &t).ok();
    t
}

pub fn expected_line() -> String {
    format!("liffscan-verify={}", token())
}

#[derive(Debug, Clone, serde::Serialize)]
pub enum Status {
    Local,
    Verified,
    NotVerified(String),
}

impl Status {
    pub fn ok(&self) -> bool {
        !matches!(self, Status::NotVerified(_))
    }
}

pub async fn check(origin: &str) -> Status {
    let Ok(u) = Url::parse(origin) else {
        return Status::NotVerified("URL 不正".into());
    };
    if scope::is_local(&u) {
        return Status::Local;
    }
    let url = format!("{}{}", u.origin().ascii_serialization(), PATH);
    match util::http()
        .get(&url)
        .timeout(std::time::Duration::from_secs(15))
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => {
            let body = r.text().await.unwrap_or_default();
            if body.lines().any(|l| l.trim() == expected_line()) {
                Status::Verified
            } else {
                Status::NotVerified(format!("{url} にトークンが一致する行がありません"))
            }
        }
        Ok(r) => Status::NotVerified(format!("{url} → {}", r.status())),
        Err(e) => Status::NotVerified(format!("{url} に接続できません: {e}")),
    }
}

pub async fn check_all(origins: &[String]) -> BTreeMap<String, Status> {
    let mut m = BTreeMap::new();
    for o in origins {
        m.insert(o.clone(), check(o).await);
    }
    m
}

pub fn instructions(origins: &[String]) -> String {
    let mut s = String::from("改ざん系テストとアクティブスキャンを行うには、対象サイトの所有確認が必要です。\n各オリジンに次のファイルを置いてください:\n\n");
    for o in origins {
        s.push_str(&format!("  {o}{PATH}\n"));
    }
    s.push_str(&format!("\n内容（1行）:\n  {}\n", expected_line()));
    s
}
