//! ZAP に記録された通信から、LINE 認証の実装パターン・API の置き場所・テストに使う代表リクエストを推定する
use std::collections::BTreeSet;

use serde::Serialize;
use serde_json::Value;
use url::Url;

use crate::browser::Tokens;
use crate::scope;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, clap::ValueEnum)]
pub enum Pattern {
    /// ID トークンを自社セッション（Cookie 等）に交換
    Exchange,
    /// 毎回 ID トークンをヘッダーで送る
    IdToken,
    /// アクセストークンを送り、サーバーが LINE に問い合わせる
    AccessToken,
    /// userId をそのまま送る（トークンなし）
    UserId,
    Unknown,
}

impl Pattern {
    pub fn label(&self) -> &'static str {
        match self {
            Pattern::Exchange => "A: IDトークン→自社セッション交換",
            Pattern::IdToken => "B: 毎回IDトークン送信",
            Pattern::AccessToken => "C: アクセストークン送信",
            Pattern::UserId => "D: userIdのみ送信",
            Pattern::Unknown => "不明",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub enum UserIdLoc {
    Query(String),
    JsonBody(String),
    Path(usize),
    Header(String),
}

#[derive(Debug, Clone, Serialize)]
pub struct Req {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub status: u16,
    pub resp_headers: Vec<(String, String)>,
    pub resp_body: String,
}

impl Req {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    pub fn sets_session(&self) -> bool {
        self.resp_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            || self.resp_body.contains("\"token\"")
            || self.resp_body.contains("\"accessToken\"")
            || self.resp_body.contains("\"sessionToken\"")
            || self.resp_body.contains("\"jwt\"")
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Probe {
    pub req: Req,
    /// 認証情報を載せるヘッダー名と接頭辞（"Authorization", "Bearer "）
    pub auth_header: Option<(String, String)>,
    pub user_id: Option<UserIdLoc>,
    /// 認証済み応答と判断する文字列（本文に自分の userId が出るなど）
    pub indicator: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Exchange {
    pub req: Req,
    /// ID トークンを入れているボディのキー（JSON）
    pub field: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Detected {
    pub pattern: Pattern,
    pub api_origins: Vec<String>,
    pub probe: Option<Probe>,
    pub exchange: Option<Exchange>,
    pub evidence: Vec<String>,
}

fn parse_headers(raw: &str) -> (String, Vec<(String, String)>) {
    let mut lines = raw.split("\r\n").filter(|l| !l.is_empty());
    let first = lines.next().unwrap_or("").to_string();
    let hs = lines
        .filter_map(|l| {
            l.split_once(':')
                .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        })
        .collect();
    (first, hs)
}

pub fn parse_message(m: &Value) -> Option<Req> {
    let (line, headers) = parse_headers(m["requestHeader"].as_str()?);
    let mut parts = line.split_whitespace();
    let method = parts.next()?.to_string();
    let url = parts.next()?.to_string();
    let (status_line, resp_headers) = parse_headers(m["responseHeader"].as_str().unwrap_or(""));
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    Some(Req {
        method,
        url,
        headers,
        body: m["requestBody"].as_str().unwrap_or("").to_string(),
        status,
        resp_headers,
        resp_body: m["responseBody"].as_str().unwrap_or("").to_string(),
    })
}

fn json_key_with_value(v: &Value, needle: &str) -> Option<String> {
    match v {
        Value::Object(o) => o.iter().find_map(|(k, v)| {
            if v.as_str() == Some(needle) {
                Some(k.clone())
            } else {
                json_key_with_value(v, needle)
            }
        }),
        Value::Array(a) => a.iter().find_map(|v| json_key_with_value(v, needle)),
        _ => None,
    }
}

fn locate_user_id(r: &Req, sub: &str) -> Option<UserIdLoc> {
    let u = Url::parse(&r.url).ok()?;
    if let Some((k, _)) = u.query_pairs().find(|(_, v)| v == sub) {
        return Some(UserIdLoc::Query(k.into_owned()));
    }
    if let Ok(j) = serde_json::from_str::<Value>(&r.body) {
        if let Some(k) = json_key_with_value(&j, sub) {
            return Some(UserIdLoc::JsonBody(k));
        }
    }
    if let Some(i) = u
        .path_segments()
        .and_then(|mut s| s.position(|seg| seg == sub))
    {
        return Some(UserIdLoc::Path(i));
    }
    r.headers
        .iter()
        .find(|(k, v)| {
            v == sub
                && !k.eq_ignore_ascii_case("authorization")
                && !k.eq_ignore_ascii_case("cookie")
        })
        .map(|(k, _)| UserIdLoc::Header(k.clone()))
}

/// トークンを運んでいるヘッダー。Authorization などの専用ヘッダーを優先し、Cookie は最後の手段
fn auth_carrier(r: &Req, token: &str) -> Option<(String, String)> {
    let find = |cookie: bool| {
        r.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("cookie") == cookie)
            .find_map(|(k, v)| v.find(token).map(|i| (k.clone(), v[..i].to_string())))
    };
    find(false).or_else(|| find(true))
}

fn score(r: &Req, sub: Option<&str>) -> i32 {
    let mut s = 0;
    if (200..300).contains(&r.status) {
        s += 10
    } else {
        return -100;
    }
    if r.method == "GET" {
        s += 5
    }
    if let Some(sub) = sub {
        if r.resp_body.contains(sub) {
            s += 20
        }
    }
    if r.resp_headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v.contains("json"))
    {
        s += 5
    }
    s
}

pub fn detect(messages: &[Value], tokens: &Tokens, app_origin: &str) -> Detected {
    let reqs: Vec<Req> = messages
        .iter()
        .filter_map(parse_message)
        .filter(|r| {
            Url::parse(&r.url)
                .map(|u| !scope::is_line_corp(&u))
                .unwrap_or(false)
        })
        .collect();
    let idt = tokens.id_token.as_deref().filter(|t| t.len() > 20);
    let act = tokens.access_token.as_deref().filter(|t| t.len() > 8);
    let sub = tokens.sub.as_deref();
    let mut evidence = vec![];
    let mut origins: BTreeSet<String> = BTreeSet::new();
    origins.insert(app_origin.to_string());

    let origin_of = |r: &Req| {
        Url::parse(&r.url)
            .map(|u| u.origin().ascii_serialization())
            .unwrap_or_default()
    };

    // ID / アクセストークンをヘッダーで送っているリクエスト
    let mut with_idt = vec![];
    let mut with_act = vec![];
    let mut exchange: Option<Exchange> = None;
    let mut with_sub = vec![];
    for r in &reqs {
        if let Some(t) = idt {
            if let Some(c) = auth_carrier(r, t) {
                with_idt.push((r.clone(), c));
                origins.insert(origin_of(r));
            } else if r.body.contains(t) && r.method != "GET" {
                if exchange.is_none() && r.status < 400 {
                    let field = serde_json::from_str::<Value>(&r.body)
                        .ok()
                        .and_then(|j| json_key_with_value(&j, t));
                    evidence.push(format!(
                        "IDトークンをボディで送信: {} {} → {}{}",
                        r.method,
                        r.url,
                        r.status,
                        if r.sets_session() {
                            "（セッション発行あり）"
                        } else {
                            ""
                        }
                    ));
                    exchange = Some(Exchange {
                        req: r.clone(),
                        field,
                    });
                }
                origins.insert(origin_of(r));
            }
        }
        if let Some(t) = act {
            if let Some(c) = auth_carrier(r, t) {
                with_act.push((r.clone(), c));
                origins.insert(origin_of(r));
            } else if r.body.contains(t)
                && r.method != "GET"
                && exchange.is_none()
                && r.status < 400
            {
                evidence.push(format!(
                    "アクセストークンをボディで送信: {} {} → {}",
                    r.method, r.url, r.status
                ));
                let field = serde_json::from_str::<Value>(&r.body)
                    .ok()
                    .and_then(|j| json_key_with_value(&j, t));
                exchange = Some(Exchange {
                    req: r.clone(),
                    field,
                });
                origins.insert(origin_of(r));
            }
        }
        if let Some(s) = sub {
            if let Some(loc) = locate_user_id(r, s) {
                with_sub.push((r.clone(), loc));
                origins.insert(origin_of(r));
            }
        }
    }

    let pick = |cands: &[(Req, (String, String))]| -> Option<Probe> {
        cands
            .iter()
            .max_by_key(|(r, _)| score(r, sub))
            .filter(|(r, _)| score(r, sub) > 0)
            .map(|(r, c)| Probe {
                req: r.clone(),
                auth_header: Some(c.clone()),
                user_id: sub.and_then(|s| locate_user_id(r, s)),
                indicator: sub.filter(|s| r.resp_body.contains(*s)).map(String::from),
            })
    };

    // 専用ヘッダーで送っているものがあれば、Cookie だけのもの（ページ読込など）は候補から外す。
    // 交換エンドポイントが見つかっていれば、Cookie に載っているのは交換後のセッションなので同様に外す。
    for v in [&mut with_idt, &mut with_act] {
        if exchange.is_some() || v.iter().any(|(_, c)| !c.0.eq_ignore_ascii_case("cookie")) {
            v.retain(|(_, c)| !c.0.eq_ignore_ascii_case("cookie"));
        }
    }
    let (pattern, probe) = if !with_idt.is_empty() {
        evidence.push(format!(
            "IDトークンをヘッダー {} で送信（{}件）",
            with_idt[0].1 .0,
            with_idt.len()
        ));
        (Pattern::IdToken, pick(&with_idt))
    } else if !with_act.is_empty() {
        evidence.push(format!(
            "アクセストークンをヘッダー {} で送信（{}件）",
            with_act[0].1 .0,
            with_act.len()
        ));
        (Pattern::AccessToken, pick(&with_act))
    } else if let Some(ex) = &exchange {
        // 交換後のセッションで叩いている API を代表にする
        let host = origin_of(&ex.req);
        let after: Vec<&Req> = reqs
            .iter()
            .filter(|r| {
                origin_of(r) == host
                    && (r.header("cookie").is_some() || r.header("authorization").is_some())
            })
            .collect();
        let best = after
            .into_iter()
            .filter(|r| r.url != ex.req.url)
            .max_by_key(|r| score(r, sub))
            .filter(|r| score(r, sub) > 0);
        let probe = best.map(|r| Probe {
            req: r.clone(),
            auth_header: if r.header("authorization").is_some() {
                let v = r.header("authorization").unwrap();
                Some((
                    "Authorization".into(),
                    v.split_whitespace()
                        .next()
                        .map(|p| format!("{p} "))
                        .unwrap_or_default(),
                ))
            } else {
                Some(("Cookie".into(), String::new()))
            },
            user_id: sub.and_then(|s| locate_user_id(r, s)),
            indicator: sub.filter(|s| r.resp_body.contains(*s)).map(String::from),
        });
        (Pattern::Exchange, probe)
    } else if !with_sub.is_empty() {
        evidence.push(format!(
            "トークン無しで userId を送信（{}件）",
            with_sub.len()
        ));
        let best = with_sub
            .iter()
            .max_by_key(|(r, _)| score(r, sub))
            .filter(|(r, _)| score(r, sub) > 0);
        (
            Pattern::UserId,
            best.map(|(r, loc)| Probe {
                req: r.clone(),
                auth_header: None,
                user_id: Some(loc.clone()),
                indicator: sub.filter(|s| r.resp_body.contains(*s)).map(String::from),
            }),
        )
    } else {
        evidence.push("LINE のトークンや userId を送るリクエストが見つかりませんでした".into());
        (Pattern::Unknown, None)
    };
    if let Some(p) = &probe {
        evidence.push(format!(
            "代表リクエスト: {} {} → {}",
            p.req.method, p.req.url, p.req.status
        ));
        if let Some(l) = &p.user_id {
            evidence.push(format!("userId の位置: {l:?}"));
        }
    }
    Detected {
        pattern,
        api_origins: origins
            .into_iter()
            .filter(|o| !o.is_empty() && o != "null")
            .collect(),
        probe,
        exchange,
        evidence,
    }
}
