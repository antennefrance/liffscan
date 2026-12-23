//! LINE 認証まわりのなりすまし検査（ZAP では見つからないもの）。すべて ZAP プロキシ経由で送る。
use std::time::Duration;

use anyhow::Result;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use reqwest::Method;
use serde::Serialize;
use serde_json::Value;
use url::Url;

use crate::browser::Tokens;
use crate::detect::{Detected, Pattern, Probe, Req, UserIdLoc};

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub enum Verdict {
    Vulnerable,
    Warning,
    Ok,
    Skipped,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub test: String,
    pub verdict: Verdict,
    pub severity: &'static str,
    pub detail: String,
    pub status: Option<u16>,
}

pub fn forge_jwt(tok: &str, alg_none: bool, patch: &[(&str, Value)]) -> Option<String> {
    let mut it = tok.split('.');
    let (h, p, s) = (it.next()?, it.next()?, it.next()?);
    let mut header: Value =
        serde_json::from_slice(&B64.decode(h.trim_end_matches('=')).ok()?).ok()?;
    let mut payload: Value =
        serde_json::from_slice(&B64.decode(p.trim_end_matches('=')).ok()?).ok()?;
    for (k, v) in patch {
        payload[*k] = v.clone();
    }
    let sig = if alg_none {
        header["alg"] = Value::from("none");
        String::new()
    } else {
        // 署名の末尾を壊す
        let mut s = s.to_string();
        s.truncate(s.len().saturating_sub(4));
        s.push_str(if tok.ends_with("AAAA") {
            "BBBB"
        } else {
            "AAAA"
        });
        s
    };
    Some(format!(
        "{}.{}.{}",
        B64.encode(header.to_string()),
        B64.encode(payload.to_string()),
        sig
    ))
}

/// 自分の別チャネルのトークンが無いときに使う「aud だけ違う」トークン（署名は不正）
fn fake_foreign(idt: &str) -> Option<String> {
    forge_jwt(idt, false, &[("aud", Value::from("1000000000"))])
}

pub struct Tester {
    http: reqwest::Client,
    probe: Probe,
    pattern: Pattern,
    tokens: Tokens,
    exchange: Option<crate::detect::Exchange>,
    pub findings: Vec<Finding>,
}

struct Resp {
    status: u16,
    body: String,
    sets_session: bool,
}

impl Tester {
    pub fn new(proxy: &str, det: &Detected, tokens: &Tokens) -> Result<Option<Self>> {
        let Some(probe) = det.probe.clone() else {
            return Ok(None);
        };
        let http = reqwest::Client::builder()
            .proxy(reqwest::Proxy::all(proxy)?)
            .danger_accept_invalid_certs(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .build()?;
        Ok(Some(Self {
            http,
            probe,
            pattern: det.pattern,
            tokens: tokens.clone(),
            exchange: det.exchange.clone(),
            findings: vec![],
        }))
    }

    fn record(
        &mut self,
        test: &str,
        verdict: Verdict,
        severity: &'static str,
        detail: String,
        status: Option<u16>,
    ) {
        let mark = match verdict {
            Verdict::Vulnerable => "❌",
            Verdict::Warning => "⚠️ ",
            Verdict::Ok => "✅",
            Verdict::Skipped => "－",
        };
        eprintln!("  {mark} {test}: {detail}");
        self.findings.push(Finding {
            test: test.into(),
            verdict,
            severity: if verdict == Verdict::Vulnerable || verdict == Verdict::Warning {
                severity
            } else {
                "info"
            },
            detail,
            status,
        });
    }

    async fn send_req(&self, r: &Req, auth: Option<&str>, user_id: Option<&str>) -> Result<Resp> {
        let mut url = Url::parse(&r.url)?;
        let mut body = r.body.clone();
        let mut extra_headers: Vec<(String, String)> = vec![];
        if let (Some(uid), Some(loc)) = (user_id, &self.probe.user_id) {
            match loc {
                UserIdLoc::Query(k) => {
                    let pairs: Vec<(String, String)> = url
                        .query_pairs()
                        .map(|(a, b)| {
                            let hit = a == *k;
                            (
                                a.into_owned(),
                                if hit { uid.to_string() } else { b.into_owned() },
                            )
                        })
                        .collect();
                    url.query_pairs_mut().clear().extend_pairs(pairs);
                }
                UserIdLoc::JsonBody(k) => {
                    if let Ok(mut j) = serde_json::from_str::<Value>(&body) {
                        replace_key(&mut j, k, uid);
                        body = j.to_string();
                    }
                }
                UserIdLoc::Path(i) => {
                    let segs: Vec<String> = url
                        .path_segments()
                        .map(|s| s.map(String::from).collect())
                        .unwrap_or_default();
                    let segs: Vec<String> = segs
                        .into_iter()
                        .enumerate()
                        .map(|(j, s)| if j == *i { uid.to_string() } else { s })
                        .collect();
                    url.set_path(&segs.join("/"));
                }
                UserIdLoc::Header(h) => extra_headers.push((h.clone(), uid.to_string())),
            }
        }
        let mut req = self
            .http
            .request(Method::from_bytes(r.method.as_bytes())?, url);
        let auth_name = self
            .probe
            .auth_header
            .as_ref()
            .map(|(k, _)| k.to_ascii_lowercase());
        for (k, v) in &r.headers {
            let kl = k.to_ascii_lowercase();
            if [
                "host",
                "content-length",
                "connection",
                "accept-encoding",
                "proxy-connection",
            ]
            .contains(&kl.as_str())
            {
                continue;
            }
            // 認証を運ぶヘッダー（と Cookie）は付け替える
            if Some(&kl) == auth_name.as_ref() || kl == "authorization" || kl == "cookie" {
                continue;
            }
            if extra_headers.iter().any(|(h, _)| h.eq_ignore_ascii_case(k)) {
                continue;
            }
            req = req.header(k, v);
        }
        for (k, v) in &extra_headers {
            req = req.header(k, v);
        }
        if let (Some(a), Some((name, prefix))) = (auth, &self.probe.auth_header) {
            req = req.header(name, format!("{prefix}{a}"));
        }
        if !body.is_empty() {
            req = req.body(body);
        }
        let resp = req.send().await?;
        let status = resp.status().as_u16();
        let sets_session = resp.headers().contains_key("set-cookie");
        let body = resp.text().await.unwrap_or_default();
        let sets_session = sets_session
            || [
                "\"token\"",
                "\"accessToken\"",
                "\"sessionToken\"",
                "\"jwt\"",
            ]
            .iter()
            .any(|k| body.contains(k));
        Ok(Resp {
            status,
            body,
            sets_session,
        })
    }

    fn logged_in(&self, r: &Resp) -> bool {
        (200..300).contains(&r.status)
            && self
                .probe
                .indicator
                .as_ref()
                .map(|i| r.body.contains(i))
                .unwrap_or(true)
    }

    /// 正規の認証情報（記録された値）
    fn own_auth(&self) -> Option<String> {
        let (name, prefix) = self.probe.auth_header.as_ref()?;
        let v = self.probe.req.header(name)?;
        Some(v.strip_prefix(prefix.as_str()).unwrap_or(v).to_string())
    }

    async fn exchange_with(&self, token: &str) -> Result<Option<Resp>> {
        let Some(ex) = &self.exchange else {
            return Ok(None);
        };
        let orig = [
            self.tokens.id_token.as_deref(),
            self.tokens.access_token.as_deref(),
        ]
        .into_iter()
        .flatten()
        .find(|t| ex.req.body.contains(*t))
        .unwrap_or_default();
        let body = ex.req.body.replace(orig, token);
        let mut req = self
            .http
            .request(Method::from_bytes(ex.req.method.as_bytes())?, &ex.req.url);
        for (k, v) in &ex.req.headers {
            let kl = k.to_ascii_lowercase();
            if ![
                "host",
                "content-length",
                "connection",
                "accept-encoding",
                "proxy-connection",
                "cookie",
                "authorization",
            ]
            .contains(&kl.as_str())
            {
                req = req.header(k, v);
            }
        }
        let resp = req.body(body).send().await?;
        let status = resp.status().as_u16();
        let sets_cookie = resp.headers().contains_key("set-cookie");
        let body = resp.text().await.unwrap_or_default();
        let sets_session = sets_cookie
            || [
                "\"token\"",
                "\"accessToken\"",
                "\"sessionToken\"",
                "\"jwt\"",
            ]
            .iter()
            .any(|k| body.contains(k));
        Ok(Some(Resp {
            status,
            body,
            sets_session,
        }))
    }

    pub async fn run(
        &mut self,
        other_user_id: Option<&str>,
        foreign_token: Option<&str>,
    ) -> Result<()> {
        let probe = self.probe.req.clone();
        let own = self.own_auth();

        // 0. 基準
        let base = self.send_req(&probe, own.as_deref(), None).await?;
        if !self.logged_in(&base) {
            self.record("基準: 正規の認証", Verdict::Skipped, "-", format!("記録した正規リクエストを再送しても認証済み応答になりません（{}）。セッション切れの可能性があります", base.status), Some(base.status));
            return Ok(());
        }
        self.record(
            "基準: 正規の認証",
            Verdict::Ok,
            "info",
            format!("{} {} → {}", probe.method, probe.url, base.status),
            Some(base.status),
        );

        // 1. 認証なし
        if self.probe.auth_header.is_some() {
            let r = self.send_req(&probe, None, None).await?;
            let v = self.logged_in(&r);
            self.record(
                "認証なしでアクセス",
                if v { Verdict::Vulnerable } else { Verdict::Ok },
                "high",
                if v {
                    "認証情報なしで保護 API が応答した".into()
                } else {
                    format!("拒否された（{}）", r.status)
                },
                Some(r.status),
            );
        }

        // 2. userId 改ざん（IDOR / なりすまし）
        if self.probe.user_id.is_some() {
            let (uid, real) = match other_user_id {
                Some(u) => (u.to_string(), true),
                None => (format!("U{}", crate::util::random_hex(32)), false),
            };
            let r = self.send_req(&probe, own.as_deref(), Some(&uid)).await?;
            let leaked = (200..300).contains(&r.status) && r.body.contains(&uid);
            let own_sub = self.tokens.sub.clone().unwrap_or_default();
            if leaked {
                self.record(
                    "userId 改ざん",
                    Verdict::Vulnerable,
                    "critical",
                    format!(
                        "自分の認証のまま userId を {uid} に変えると、その利用者として応答した"
                    ),
                    Some(r.status),
                );
            } else if r.status == 401
                || r.status == 403
                || (!own_sub.is_empty() && r.body.contains(&own_sub))
            {
                self.record(
                    "userId 改ざん",
                    Verdict::Ok,
                    "info",
                    format!("他人の userId は反映されない（{}）", r.status),
                    Some(r.status),
                );
            } else if !real && r.status == 404 {
                self.record("userId 改ざん", Verdict::Warning, "high", "存在しない userId で 404。認可ではなく存在チェックで弾いている可能性があります。--other-user-id に自分の2つ目のテストアカウントを指定して再確認してください".into(), Some(r.status));
            } else {
                self.record(
                    "userId 改ざん",
                    Verdict::Warning,
                    "medium",
                    format!(
                        "判定できない応答（{}）。レポートの通信を目視確認してください",
                        r.status
                    ),
                    Some(r.status),
                );
            }
        } else {
            self.record(
                "userId 改ざん",
                Verdict::Skipped,
                "-",
                "リクエストに userId が含まれていない".into(),
                None,
            );
        }

        // 3. 偽造 ID トークン
        if let Some(idt) = self
            .tokens
            .id_token
            .clone()
            .filter(|t| t.split('.').count() == 3)
        {
            let victim = other_user_id
                .map(String::from)
                .unwrap_or_else(|| format!("U{}", crate::util::random_hex(32)));
            let cases: Vec<(&str, Option<String>)> = vec![
                ("署名改ざん JWT", forge_jwt(&idt, false, &[])),
                ("alg:none JWT", forge_jwt(&idt, true, &[])),
                (
                    "sub 書き換え JWT",
                    forge_jwt(&idt, false, &[("sub", Value::from(victim.clone()))]),
                ),
                (
                    "期限切れに改ざんした JWT",
                    forge_jwt(&idt, false, &[("exp", Value::from(1_000_000_000))]),
                ),
            ];
            for (name, tok) in cases {
                let Some(tok) = tok else { continue };
                match self.pattern {
                    Pattern::IdToken => {
                        let r = self.send_req(&probe, Some(&tok), None).await?;
                        let v = (200..300).contains(&r.status)
                            && (self.logged_in(&r) || r.body.contains(&victim));
                        self.record(
                            name,
                            if v { Verdict::Vulnerable } else { Verdict::Ok },
                            "critical",
                            if v {
                                "偽造トークンが受理された（署名 / exp を検証していない）".into()
                            } else {
                                format!("拒否された（{}）", r.status)
                            },
                            Some(r.status),
                        );
                    }
                    Pattern::Exchange => {
                        if let Some(r) = self.exchange_with(&tok).await? {
                            let v = (200..300).contains(&r.status) && r.sets_session;
                            self.record(
                                &format!("{name}（交換エンドポイント）"),
                                if v { Verdict::Vulnerable } else { Verdict::Ok },
                                "critical",
                                if v {
                                    "偽造トークンでセッションが発行された".into()
                                } else {
                                    format!("拒否された（{}）", r.status)
                                },
                                Some(r.status),
                            );
                        }
                    }
                    _ => {}
                }
            }
        }

        // 4. 別チャネルのトークン流用（aud / client_id 未検証）
        let (foreign, real_foreign) = match foreign_token {
            Some(t) => (Some(t.to_string()), true),
            None => (
                self.tokens
                    .id_token
                    .as_deref()
                    .and_then(fake_foreign)
                    .filter(|_| {
                        self.pattern == Pattern::IdToken || self.pattern == Pattern::Exchange
                    }),
                false,
            ),
        };
        match (foreign, self.pattern) {
            (Some(t), Pattern::IdToken | Pattern::AccessToken) => {
                let r = self.send_req(&probe, Some(&t), None).await?;
                let v = (200..300).contains(&r.status);
                let what = if real_foreign {
                    "別チャネルのトークン"
                } else {
                    "aud を別チャネルに書き換えたトークン"
                };
                self.record(
                    "別チャネルのトークン流用",
                    if v { Verdict::Vulnerable } else { Verdict::Ok },
                    "critical",
                    if v {
                        format!("{what}が受理された（aud / client_id を検証していない）")
                    } else {
                        format!("拒否された（{}）", r.status)
                    },
                    Some(r.status),
                );
            }
            (Some(t), Pattern::Exchange) => {
                if let Some(r) = self.exchange_with(&t).await? {
                    let v = (200..300).contains(&r.status) && r.sets_session;
                    self.record(
                        "別チャネルのトークン流用（交換エンドポイント）",
                        if v { Verdict::Vulnerable } else { Verdict::Ok },
                        "critical",
                        if v {
                            "別チャネルのトークンでセッションが発行された".into()
                        } else {
                            format!("拒否された（{}）", r.status)
                        },
                        Some(r.status),
                    );
                }
            }
            (_, Pattern::UserId | Pattern::Unknown) => {}
            _ => self.record(
                "別チャネルのトークン流用",
                Verdict::Skipped,
                "-",
                "アクセストークン方式では --foreign-token（自分の別 LIFF チャネルで取得）が必要"
                    .into(),
                None,
            ),
        }

        // 5. D パターン: トークン無しで他人として振る舞えるか
        if self.pattern == Pattern::UserId {
            self.record("認証方式", Verdict::Vulnerable, "critical", "LINE のトークンを送らず userId だけで利用者を識別している。userId は他人も知り得る値なので、なりすましが可能".into(), None);
        }
        Ok(())
    }
}

fn replace_key(v: &mut Value, key: &str, new: &str) {
    match v {
        Value::Object(o) => {
            for (k, val) in o.iter_mut() {
                if k == key && val.is_string() {
                    *val = Value::from(new);
                } else {
                    replace_key(val, key, new);
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| replace_key(x, key, new)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tok() -> String {
        format!(
            "{}.{}.{}",
            B64.encode(r#"{"alg":"HS256"}"#),
            B64.encode(r#"{"sub":"Uabc","aud":"1","exp":9}"#),
            "sigsigsig"
        )
    }

    #[test]
    fn forge() {
        let f = forge_jwt(&tok(), true, &[]).unwrap();
        let h: Value =
            serde_json::from_slice(&B64.decode(f.split('.').next().unwrap()).unwrap()).unwrap();
        assert_eq!(h["alg"], "none");
        assert!(f.ends_with('.'));
        let f = forge_jwt(&tok(), false, &[("sub", Value::from("Uother"))]).unwrap();
        let p: Value =
            serde_json::from_slice(&B64.decode(f.split('.').nth(1).unwrap()).unwrap()).unwrap();
        assert_eq!(p["sub"], "Uother");
        assert_ne!(f.split('.').nth(2).unwrap(), "sigsigsig");
    }
}
