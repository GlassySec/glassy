//! A minimal database interface shared by the SQLite and Postgres backends
//! (V1 B1b): run SQL with parameters, get owned rows.
//!
//! The read code (`read.rs`, search, ledger verification) is written once
//! against [`Db`], in SQLite's dialect with `?N` placeholders. The Postgres
//! implementation translates the few dialect differences (see
//! `pg::translate`). Decoding rows happens once, in shared code, so both
//! backends return identical results by construction; parity tests check
//! the SQL.

use serde_json::Value as Json;

use crate::Error;

/// A column value or a parameter.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl From<i64> for Value {
    fn from(v: i64) -> Self {
        Value::Int(v)
    }
}
impl From<&str> for Value {
    fn from(v: &str) -> Self {
        Value::Text(v.to_owned())
    }
}
impl From<String> for Value {
    fn from(v: String) -> Self {
        Value::Text(v)
    }
}
impl From<&String> for Value {
    fn from(v: &String) -> Self {
        Value::Text(v.clone())
    }
}
impl<T: Into<Value>> From<Option<T>> for Value {
    fn from(v: Option<T>) -> Self {
        v.map_or(Value::Null, Into::into)
    }
}

/// SQL dialect of a [`Db`] (for the few queries that must differ).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    Sqlite,
    Postgres,
}

/// One result row, owned.
#[derive(Debug, Clone, Default)]
pub struct Row(pub Vec<Value>);

fn bad(i: usize, want: &str, got: &Value) -> Error {
    Error::Db(format!("column {i}: expected {want}, got {got:?}"))
}

impl Row {
    fn at(&self, i: usize) -> Result<&Value, Error> {
        self.0
            .get(i)
            .ok_or_else(|| Error::Db(format!("no column {i}")))
    }

    pub fn opt_int(&self, i: usize) -> Result<Option<i64>, Error> {
        match self.at(i)? {
            Value::Null => Ok(None),
            Value::Int(n) => Ok(Some(*n)),
            Value::Real(f) if f.fract() == 0.0 => Ok(Some(*f as i64)),
            Value::Text(s) => s
                .parse()
                .map(Some)
                .map_err(|_| bad(i, "integer", &Value::Text(s.clone()))),
            v => Err(bad(i, "integer", v)),
        }
    }
    pub fn int(&self, i: usize) -> Result<i64, Error> {
        self.opt_int(i)?
            .ok_or_else(|| bad(i, "integer", &Value::Null))
    }
    pub fn opt_real(&self, i: usize) -> Result<Option<f64>, Error> {
        match self.at(i)? {
            Value::Null => Ok(None),
            Value::Real(f) => Ok(Some(*f)),
            Value::Int(n) => Ok(Some(*n as f64)),
            v => Err(bad(i, "real", v)),
        }
    }
    pub fn opt_text(&self, i: usize) -> Result<Option<String>, Error> {
        match self.at(i)? {
            Value::Null => Ok(None),
            Value::Text(s) => Ok(Some(s.clone())),
            Value::Int(n) => Ok(Some(n.to_string())),
            Value::Blob(b) => Ok(Some(String::from_utf8_lossy(b).into_owned())),
            v => Err(bad(i, "text", v)),
        }
    }
    pub fn text(&self, i: usize) -> Result<String, Error> {
        self.opt_text(i)?
            .ok_or_else(|| bad(i, "text", &Value::Null))
    }
    pub fn flag(&self, i: usize) -> Result<bool, Error> {
        Ok(self.opt_int(i)?.unwrap_or(0) != 0)
    }
    pub fn opt_blob(&self, i: usize) -> Result<Option<Vec<u8>>, Error> {
        match self.at(i)? {
            Value::Null => Ok(None),
            Value::Blob(b) => Ok(Some(b.clone())),
            Value::Text(s) => Ok(Some(s.clone().into_bytes())),
            v => Err(bad(i, "blob", v)),
        }
    }
    /// A JSON text column, parsed (`Null` if absent or invalid).
    pub fn json(&self, i: usize) -> Result<Json, Error> {
        Ok(self
            .opt_text(i)?
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or(Json::Null))
    }
    /// A JSON array of strings.
    pub fn json_list(&self, i: usize) -> Result<Vec<String>, Error> {
        Ok(match self.json(i)? {
            Json::Array(a) => a
                .into_iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect(),
            _ => Vec::new(),
        })
    }
}

/// Run SQL. Statements are written in SQLite's dialect with `?N`
/// placeholders; other implementations translate.
pub trait Db {
    fn dialect(&self) -> Dialect;
    fn query(&self, sql: &str, params: &[Value]) -> Result<Vec<Row>, Error>;
    fn query_one(&self, sql: &str, params: &[Value]) -> Result<Option<Row>, Error> {
        Ok(self.query(sql, params)?.into_iter().next())
    }
    /// Decrypt a blob stored encrypted at rest (codec `enc-…`). Only
    /// team-server connections that hold their organization's key can.
    fn unseal_blob(&self, hash: &str, _sealed: &[u8]) -> Result<Vec<u8>, Error> {
        Err(Error::Db(format!("blob {hash} is encrypted; no key here")))
    }
}

impl rusqlite::ToSql for Value {
    fn to_sql(&self) -> rusqlite::Result<rusqlite::types::ToSqlOutput<'_>> {
        use rusqlite::types::{ToSqlOutput, ValueRef};
        Ok(match self {
            Value::Null => ToSqlOutput::Borrowed(ValueRef::Null),
            Value::Int(n) => ToSqlOutput::Borrowed(ValueRef::Integer(*n)),
            Value::Real(f) => ToSqlOutput::Borrowed(ValueRef::Real(*f)),
            Value::Text(s) => ToSqlOutput::Borrowed(ValueRef::Text(s.as_bytes())),
            Value::Blob(b) => ToSqlOutput::Borrowed(ValueRef::Blob(b)),
        })
    }
}

impl Db for rusqlite::Connection {
    fn dialect(&self) -> Dialect {
        Dialect::Sqlite
    }

    fn query(&self, sql: &str, params: &[Value]) -> Result<Vec<Row>, Error> {
        use rusqlite::types::ValueRef;
        let mut stmt = self.prepare_cached(sql)?;
        let n = stmt.column_count();
        let rows = stmt.query_map(rusqlite::params_from_iter(params.iter()), |r| {
            (0..n)
                .map(|i| {
                    Ok(match r.get_ref(i)? {
                        ValueRef::Null => Value::Null,
                        ValueRef::Integer(v) => Value::Int(v),
                        ValueRef::Real(v) => Value::Real(v),
                        ValueRef::Text(t) => Value::Text(String::from_utf8_lossy(t).into_owned()),
                        ValueRef::Blob(b) => Value::Blob(b.to_vec()),
                    })
                })
                .collect::<rusqlite::Result<Vec<Value>>>()
                .map(Row)
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

/// `?,?,?` placeholders for an `IN (…)` list, numbered from `start`.
pub fn placeholders(start: usize, n: usize) -> String {
    (start..start + n)
        .map(|i| format!("?{i}"))
        .collect::<Vec<_>>()
        .join(",")
}
