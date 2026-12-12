//! The detection content pack (Phase C, C7c): every Sigma rule in
//! `content/sigma/rules` fires on its positive fixtures and not on its
//! negative ones.
//!
//! This is a small evaluator for the Sigma features the pack uses (field
//! equality, `startswith`/`endswith`/`contains`, lists as OR, `and`/`or`/
//! `not` conditions, and the `event_count` and `temporal_ordered`
//! correlations), on canonical security events. It runs in every CI job
//! with no Python. Converting the rules to Splunk, Sentinel and Elastic
//! queries uses pySigma (`.github/workflows/content.yml`, run by hand).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use helmlock_core::siem::SecurityEvent;
use serde_json::{Map, Value};

type R<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn content() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../content/sigma")
}

// ---- a YAML subset: block maps, block lists, plain or quoted scalars ----------

fn scalar(s: &str) -> Value {
    let s = s.trim();
    if let Some(q) = s.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
        return Value::String(q.to_owned());
    }
    if let Some(q) = s.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')) {
        return Value::String(q.to_owned());
    }
    match s {
        "true" => Value::Bool(true),
        "false" => Value::Bool(false),
        _ => s
            .parse::<i64>()
            .map(Value::from)
            .unwrap_or_else(|_| Value::String(s.to_owned())),
    }
}

fn parse_block(lines: &[(usize, String)], i: &mut usize, indent: usize) -> Value {
    if *i < lines.len() && lines[*i].0 == indent && lines[*i].1.starts_with("- ") {
        let mut list = Vec::new();
        while *i < lines.len() && lines[*i].0 == indent && lines[*i].1.starts_with("- ") {
            list.push(scalar(&lines[*i].1[2..]));
            *i += 1;
        }
        return Value::Array(list);
    }
    let mut map = Map::new();
    while *i < lines.len() && lines[*i].0 == indent {
        let line = lines[*i].1.clone();
        *i += 1;
        let (key, rest) = line.split_once(':').unwrap_or((&line, ""));
        let value = if rest.trim().is_empty() {
            match lines.get(*i) {
                Some((n, _)) if *n > indent => {
                    let n = *n;
                    parse_block(lines, i, n)
                }
                _ => Value::Null,
            }
        } else {
            scalar(rest)
        };
        map.insert(key.trim().to_owned(), value);
    }
    Value::Object(map)
}

fn yaml(text: &str) -> Value {
    let lines: Vec<(usize, String)> = text
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .map(|l| (l.len() - l.trim_start().len(), l.trim().to_owned()))
        .collect();
    let mut i = 0;
    parse_block(&lines, &mut i, 0)
}

// ---- detection -------------------------------------------------------------------

/// Every value at a dotted path, descending into arrays.
fn values<'a>(v: &'a Value, path: &str) -> Vec<&'a Value> {
    let mut cur = vec![v];
    for key in path.split('.') {
        let mut next = Vec::new();
        for c in cur {
            match c {
                Value::Array(a) => next.extend(a.iter().filter_map(|x| x.get(key))),
                other => next.extend(other.get(key)),
            }
        }
        cur = next;
    }
    cur
}

fn field_matches(event: &Value, field: &str, wanted: &Value) -> bool {
    let (path, modifier) = field.split_once('|').unwrap_or((field, ""));
    let wanted: Vec<&Value> = match wanted {
        Value::Array(a) => a.iter().collect(),
        other => vec![other],
    };
    let got = values(event, path);
    wanted.iter().any(|w| {
        got.iter().any(|g| match (g, w) {
            (Value::String(g), Value::String(w)) => {
                let (g, w) = (g.to_lowercase(), w.to_lowercase());
                match modifier {
                    "startswith" => g.starts_with(&w),
                    "endswith" => g.ends_with(&w),
                    "contains" => g.contains(&w),
                    _ => g == w,
                }
            }
            (g, w) => g == w,
        })
    })
}

fn selection_matches(event: &Value, sel: &Value) -> bool {
    match sel {
        Value::Object(m) => m.iter().all(|(f, w)| field_matches(event, f, w)),
        Value::Array(alts) => alts.iter().any(|s| selection_matches(event, s)),
        _ => false,
    }
}

/// `a and not (b or c)`: not > and > or.
fn condition(expr: &str, eval: &dyn Fn(&str) -> bool) -> bool {
    let spaced = expr.replace('(', " ( ").replace(')', " ) ");
    let tokens: Vec<&str> = spaced.split_whitespace().collect();
    fn or(t: &[&str], i: &mut usize, e: &dyn Fn(&str) -> bool) -> bool {
        let mut v = and(t, i, e);
        while t.get(*i) == Some(&"or") {
            *i += 1;
            let r = and(t, i, e);
            v = v || r;
        }
        v
    }
    fn and(t: &[&str], i: &mut usize, e: &dyn Fn(&str) -> bool) -> bool {
        let mut v = not(t, i, e);
        while t.get(*i) == Some(&"and") {
            *i += 1;
            let r = not(t, i, e);
            v = v && r;
        }
        v
    }
    fn not(t: &[&str], i: &mut usize, e: &dyn Fn(&str) -> bool) -> bool {
        match t.get(*i) {
            Some(&"not") => {
                *i += 1;
                !not(t, i, e)
            }
            Some(&"(") => {
                *i += 1;
                let v = or(t, i, e);
                *i += 1; // ")"
                v
            }
            Some(id) => {
                *i += 1;
                e(id)
            }
            None => false,
        }
    }
    let mut i = 0;
    or(&tokens, &mut i, eval)
}

fn detects(rule: &Value, event: &Value) -> bool {
    let det = &rule["detection"];
    let cond = det["condition"].as_str().unwrap_or("");
    condition(cond, &|name| selection_matches(event, &det[name]))
}

// ---- correlations ------------------------------------------------------------------

fn timespan_ms(s: &str) -> i64 {
    let (n, unit) = s.split_at(s.len() - 1);
    let n: i64 = n.parse().unwrap_or(0);
    n * match unit {
        "s" => 1000,
        "m" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        _ => 0,
    }
}

fn group_key(event: &Value, by: &[Value]) -> String {
    by.iter()
        .map(|f| {
            values(event, f.as_str().unwrap_or(""))
                .first()
                .map(|v| v.to_string())
                .unwrap_or_default()
        })
        .collect::<Vec<_>>()
        .join("\0")
}

fn correlation_fires(corr: &Value, by_name: &BTreeMap<String, Value>, events: &[Value]) -> bool {
    let c = &corr["correlation"];
    let rules: Vec<&Value> = c["rules"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| by_name.get(n.as_str().unwrap_or("")))
        .collect();
    let by = c["group-by"].as_array().cloned().unwrap_or_default();
    let span = timespan_ms(c["timespan"].as_str().unwrap_or("0s"));
    let mut sorted: Vec<&Value> = events.iter().collect();
    sorted.sort_by_key(|e| e["time"].as_i64().unwrap_or(0));
    match c["type"].as_str() {
        Some("event_count") => {
            let gte = c["condition"]["gte"].as_i64().unwrap_or(i64::MAX);
            let mut groups: BTreeMap<String, Vec<i64>> = BTreeMap::new();
            for e in sorted
                .iter()
                .filter(|e| rules.iter().any(|r| detects(r, e)))
            {
                groups
                    .entry(group_key(e, &by))
                    .or_default()
                    .push(e["time"].as_i64().unwrap_or(0));
            }
            groups.values().any(|times| {
                times.iter().enumerate().any(|(i, t0)| {
                    times[i..].iter().take_while(|t| **t - t0 <= span).count() as i64 >= gte
                })
            })
        }
        Some("temporal_ordered") => {
            let mut groups: BTreeMap<String, Vec<&Value>> = BTreeMap::new();
            for e in &sorted {
                groups.entry(group_key(e, &by)).or_default().push(e);
            }
            groups.values().any(|evs| {
                evs.iter().enumerate().any(|(i, first)| {
                    if !detects(rules[0], first) {
                        return false;
                    }
                    let t0 = first["time"].as_i64().unwrap_or(0);
                    let mut next = 1;
                    for e in &evs[i + 1..] {
                        if e["time"].as_i64().unwrap_or(0) - t0 > span {
                            break;
                        }
                        if next < rules.len() && detects(rules[next], e) {
                            next += 1;
                        }
                    }
                    next == rules.len()
                })
            })
        }
        _ => false,
    }
}

// ---- the test ------------------------------------------------------------------------

fn fixtures(stem: &str, kind: &str) -> R<Vec<Value>> {
    let path = content()
        .join("tests")
        .join(format!("{stem}.{kind}.ndjson"));
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        // Fixtures are real canonical events.
        let _: SecurityEvent = serde_json::from_str(line)?;
        out.push(serde_json::from_str(line)?);
    }
    Ok(out)
}

#[test]
fn every_rule_fires_on_its_positives_and_not_its_negatives() -> R {
    let mut rules: Vec<(String, Value)> = Vec::new();
    for entry in std::fs::read_dir(content().join("rules"))? {
        let path = entry?.path();
        if path.extension().is_some_and(|e| e == "yml") {
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_owned();
            rules.push((stem, yaml(&std::fs::read_to_string(&path)?)));
        }
    }
    rules.sort_by(|a, b| a.0.cmp(&b.0));
    assert!(rules.len() >= 10, "{}", rules.len());
    let by_name: BTreeMap<String, Value> = rules
        .iter()
        .filter_map(|(_, r)| r["name"].as_str().map(|n| (n.to_owned(), r.clone())))
        .collect();
    let mut ids = std::collections::BTreeSet::new();
    for (stem, rule) in &rules {
        for key in [
            "title",
            "id",
            "status",
            "description",
            "author",
            "date",
            "level",
        ] {
            assert!(rule[key].is_string(), "{stem}: missing {key}");
        }
        assert_eq!(rule["license"], "Apache-2.0", "{stem}");
        let id = rule["id"].as_str().unwrap_or("");
        assert!(
            id.starts_with("a11a5e00-0000-4000-8000-") && id.len() == 36,
            "{stem}: {id}"
        );
        assert!(ids.insert(id.to_owned()), "{stem}: duplicate id");
        let pos = fixtures(stem, "positive")?;
        let neg = fixtures(stem, "negative")?;
        assert!(!pos.is_empty() && !neg.is_empty(), "{stem}: fixtures");
        if rule["correlation"].is_object() {
            for n in rule["correlation"]["rules"]
                .as_array()
                .into_iter()
                .flatten()
            {
                assert!(
                    by_name.contains_key(n.as_str().unwrap_or("")),
                    "{stem}: unknown rule {n}"
                );
            }
            assert!(
                correlation_fires(rule, &by_name, &pos),
                "{stem}: missed its positives"
            );
            assert!(
                !correlation_fires(rule, &by_name, &neg),
                "{stem}: fired on its negatives"
            );
        } else {
            assert_eq!(rule["logsource"]["product"], "helmlock", "{stem}");
            for e in &pos {
                assert!(detects(rule, e), "{stem}: missed {e}");
            }
            for e in &neg {
                assert!(!detects(rule, e), "{stem}: fired on {e}");
            }
        }
    }
    Ok(())
}

#[test]
fn the_yaml_subset_and_conditions() {
    let v = yaml("a: 1\nb:\n    c: x\n    d:\n        - y\n        - 'z'\ne: true\n");
    assert_eq!(v["a"], 1);
    assert_eq!(v["b"]["c"], "x");
    assert_eq!(v["b"]["d"][1], "z");
    assert_eq!(v["e"], true);
    let t = |n: &str| n == "a" || n == "c";
    assert!(condition("a and not b", &t));
    assert!(!condition("a and b", &t));
    assert!(condition("b or (a and c)", &t));
    assert!(!condition("not (a or b)", &t));
}
