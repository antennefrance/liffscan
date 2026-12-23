use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use anyhow::Result;
use serde::Serialize;
use serde_json::Value;

use crate::authtest::{Finding, Verdict};
use crate::detect::Detected;
use crate::verify::Status;

#[derive(Serialize)]
pub struct Report<'a> {
    pub tool: &'static str,
    pub version: &'static str,
    pub started_at: String,
    pub liff_url: &'a str,
    pub app_origin: &'a str,
    pub pages: &'a [String],
    pub detected: &'a Detected,
    pub ownership: &'a BTreeMap<String, Status>,
    pub auth_findings: &'a [Finding],
    pub zap_alerts: Vec<AlertSummary>,
    pub active_scan: bool,
}

#[derive(Serialize, Clone)]
pub struct AlertSummary {
    pub risk: String,
    pub name: String,
    pub count: usize,
    pub example_url: String,
    pub param: String,
    pub solution: String,
}

pub fn summarize_alerts(alerts: &[Value]) -> Vec<AlertSummary> {
    let mut m: BTreeMap<(u8, String), AlertSummary> = BTreeMap::new();
    for a in alerts {
        let risk = a["risk"].as_str().unwrap_or("Informational").to_string();
        let order = match risk.as_str() {
            "High" => 0,
            "Medium" => 1,
            "Low" => 2,
            _ => 3,
        };
        let name = a["alert"]
            .as_str()
            .or(a["name"].as_str())
            .unwrap_or("?")
            .to_string();
        let e = m
            .entry((order, name.clone()))
            .or_insert_with(|| AlertSummary {
                risk: risk.clone(),
                name,
                count: 0,
                example_url: a["url"].as_str().unwrap_or("").to_string(),
                param: a["param"].as_str().unwrap_or("").to_string(),
                solution: a["solution"]
                    .as_str()
                    .unwrap_or("")
                    .chars()
                    .take(200)
                    .collect(),
            });
        e.count += 1;
    }
    m.into_values().collect()
}

pub fn write(dir: &Path, r: &Report) -> Result<()> {
    std::fs::write(dir.join("report.json"), serde_json::to_string_pretty(r)?)?;
    let mut s = String::new();
    writeln!(s, "# liffscan レポート\n")?;
    writeln!(
        s,
        "- 対象: {}\n- アプリのオリジン: {}\n- 実行: {}\n- liffscan {}\n",
        r.liff_url, r.app_origin, r.started_at, r.version
    )?;
    writeln!(s, "## 判定サマリー\n")?;
    let vul = r
        .auth_findings
        .iter()
        .filter(|f| f.verdict == Verdict::Vulnerable)
        .count();
    let warn = r
        .auth_findings
        .iter()
        .filter(|f| f.verdict == Verdict::Warning)
        .count();
    let hi = r
        .zap_alerts
        .iter()
        .filter(|a| a.risk == "High")
        .map(|a| a.count)
        .sum::<usize>();
    let med = r
        .zap_alerts
        .iter()
        .filter(|a| a.risk == "Medium")
        .map(|a| a.count)
        .sum::<usize>();
    writeln!(s, "| 区分 | 件数 |\n|---|---|\n| LINE 認証: 脆弱 | {vul} |\n| LINE 認証: 要確認 | {warn} |\n| ZAP: High | {hi} |\n| ZAP: Medium | {med} |\n")?;

    writeln!(
        s,
        "## LINE 認証の実装\n\n**判定: {}**\n",
        r.detected.pattern.label()
    )?;
    for e in &r.detected.evidence {
        writeln!(s, "- {e}")?;
    }
    writeln!(s, "\nAPI のオリジン:")?;
    for o in &r.detected.api_origins {
        let st = match r.ownership.get(o) {
            Some(Status::Local) => "ローカル",
            Some(Status::Verified) => "所有確認済み",
            Some(Status::NotVerified(_)) => "未確認（改ざん系テスト・アクティブスキャン対象外）",
            None => "-",
        };
        writeln!(s, "- {o} — {st}")?;
    }

    writeln!(s, "\n## LINE 認証テスト\n")?;
    if r.auth_findings.is_empty() {
        writeln!(
            s,
            "実行していません（所有確認がない、または代表リクエストが見つからない）。\n"
        )?;
    } else {
        writeln!(s, "| 結果 | テスト | 内容 | HTTP |\n|---|---|---|---|")?;
        for f in r.auth_findings {
            let m = match f.verdict {
                Verdict::Vulnerable => "❌ 脆弱",
                Verdict::Warning => "⚠️ 要確認",
                Verdict::Ok => "✅ OK",
                Verdict::Skipped => "－ 省略",
            };
            writeln!(
                s,
                "| {m} | {} | {} | {} |",
                f.test,
                f.detail.replace('|', "/"),
                f.status.map(|x| x.to_string()).unwrap_or_default()
            )?;
        }
    }

    writeln!(
        s,
        "\n## ZAP の検出（{}）\n",
        if r.active_scan {
            "パッシブ + アクティブ"
        } else {
            "パッシブのみ"
        }
    )?;
    if r.zap_alerts.is_empty() {
        writeln!(s, "検出なし")?;
    } else {
        writeln!(s, "| リスク | 名称 | 件数 | 例 |\n|---|---|---|---|")?;
        for a in &r.zap_alerts {
            writeln!(
                s,
                "| {} | {} | {} | `{}` {} |",
                a.risk,
                a.name,
                a.count,
                a.example_url.chars().take(90).collect::<String>(),
                if a.param.is_empty() {
                    String::new()
                } else {
                    format!("param=`{}`", a.param)
                }
            )?;
        }
        writeln!(s, "\n詳細は zap-report.html を参照してください。")?;
    }

    writeln!(s, "\n## 巡回したページ\n")?;
    for p in r.pages {
        writeln!(s, "- {p}")?;
    }
    writeln!(
        s,
        "\n---\nこのレポートには診断対象の通信内容が含まれます。取り扱いに注意してください。"
    )?;
    std::fs::write(dir.join("report.md"), s)?;
    Ok(())
}
