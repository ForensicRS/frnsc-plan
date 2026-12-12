//! Canonical JSON: a strict subset of RFC 8785, the JSON Canonicalization Scheme (JCS).
//!
//! The canonical bytes of a JSON value are what forensic-rs digests and signs, so two programs
//! in any language agree on them from this description alone:
//!
//! * no whitespace between tokens;
//! * object members sorted by their names compared as UTF-16 code units (JCS §3.2.3);
//! * strings in UTF-8, escaping only `"` and `\` and the control characters below U+0020:
//!   `\b` `\f` `\n` `\r` `\t` by name and the others as `\u00xx` (lowercase hex); everything
//!   else literal;
//! * **integers only**, between `-(2^53 - 1)` and `2^53 - 1`, in plain decimal.
//!
//! The last rule is the subset: a float or a larger integer is an error, not a number printed
//! the way JCS's ECMAScript algorithm would. No plan, lock, manifest or seal has one, and
//! refusing them keeps a verifier free of floating-point formatting. Within the subset the
//! output is exactly JCS's.
//!
//! Bytes that name the same member twice in one object are refused, not resolved: a parser that
//! keeps the last one would digest a document a reader sees differently (a decoy `tasks` above
//! the real one), so [`canonicalize`] and [`digest_json`] fail on them, at any depth.

use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use crate::digest::sha256;
use crate::error::{SealError, SealResult};

/// The largest integer magnitude the canonical form accepts: `2^53 - 1`, the largest an IEEE
/// double holds exactly (I-JSON, RFC 7493).
pub const MAX_INTEGER: u64 = (1 << 53) - 1;

/// The canonical bytes of `value`.
pub fn to_canonical(value: &Value) -> SealResult<Vec<u8>> {
    let mut out = Vec::new();
    write_value(value, &mut out)?;
    Ok(out)
}

/// Parses `json` and returns its canonical bytes. A member named twice in one object is an
/// error.
pub fn canonicalize(json: &[u8]) -> SealResult<Vec<u8>> {
    to_canonical(&parse_strict(json)?)
}

/// Parses `json` like `serde_json`, but refuses an object that names a member twice.
pub fn parse_strict(json: &[u8]) -> SealResult<Value> {
    Ok(serde_json::from_slice::<Strict>(json)?.0)
}

/// A JSON value whose objects never repeat a member name.
struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StrictVisitor).map(Strict)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        // Kept as a float so the canonical writer refuses it with its own message.
        Ok(Number::from_f64(v).map_or(Value::Null, Value::Number))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(Strict(item)) = seq.next_element()? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut members = Map::new();
        while let Some(name) = map.next_key::<String>()? {
            let Strict(value) = map.next_value()?;
            if members.contains_key(&name) {
                return Err(serde::de::Error::custom(format!(
                    "member \"{name}\" appears twice in one object"
                )));
            }
            members.insert(name, value);
        }
        Ok(Value::Object(members))
    }
}

/// Whether `json` is already exactly in canonical form.
pub fn is_canonical(json: &[u8]) -> bool {
    canonicalize(json).is_ok_and(|c| c == json)
}

/// `sha256:<hex>` of the canonical bytes of `value`.
pub fn digest(value: &Value) -> SealResult<String> {
    Ok(sha256(&to_canonical(value)?))
}

/// `sha256:<hex>` of the canonical bytes of the JSON document `json`: whitespace and member
/// order do not change it.
pub fn digest_json(json: &[u8]) -> SealResult<String> {
    Ok(sha256(&canonicalize(json)?))
}

/// `value` serialized and returned as canonical bytes.
pub fn to_canonical_of<T: serde::Serialize>(value: &T) -> SealResult<Vec<u8>> {
    to_canonical(&serde_json::to_value(value)?)
}

fn write_value(value: &Value, out: &mut Vec<u8>) -> SealResult<()> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => {
            let text = if let Some(u) = n.as_u64() {
                if u > MAX_INTEGER {
                    return Err(SealError::NotCanonical(format!(
                        "integer {u} is beyond 2^53 - 1"
                    )));
                }
                u.to_string()
            } else if let Some(i) = n.as_i64() {
                if i.unsigned_abs() > MAX_INTEGER {
                    return Err(SealError::NotCanonical(format!(
                        "integer {i} is beyond -(2^53 - 1)"
                    )));
                }
                i.to_string()
            } else {
                return Err(SealError::NotCanonical(format!(
                    "{n} is not an integer; the canonical form has no floats"
                )));
            };
            out.extend_from_slice(text.as_bytes());
        }
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_value(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut members: Vec<(Vec<u16>, &String, &Value)> = map
                .iter()
                .map(|(k, v)| (k.encode_utf16().collect(), k, v))
                .collect();
            members.sort_by(|a, b| a.0.cmp(&b.0));
            out.push(b'{');
            for (i, (_, name, member)) in members.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_string(name, out);
                out.push(b':');
                write_value(member, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn write_string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for c in s.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{08}' => out.extend_from_slice(b"\\b"),
            '\u{0C}' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if u32::from(c) < 0x20 => {
                out.extend_from_slice(format!("\\u{:04x}", u32::from(c)).as_bytes());
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canon(json: &str) -> String {
        String::from_utf8(canonicalize(json.as_bytes()).unwrap()).unwrap()
    }

    #[test]
    fn a_member_named_twice_is_refused_at_any_depth() {
        // A decoy `tasks` above the real one: a reader sees the first, a last-wins parser
        // digests the second.
        let decoy =
            br#"{"tasks":[{"parser":"decoy"}],"plan_version":1,"tasks":[{"parser":"real"}]}"#;
        let error = canonicalize(decoy).unwrap_err().to_string();
        assert!(error.contains("\"tasks\" appears twice"), "{error}");
        assert!(digest_json(decoy).is_err());
        assert!(canonicalize(br#"{"a":[{"b":1,"b":2}]}"#).is_err());
        // The same name in two different objects is fine.
        assert_eq!(
            canon(r#"{"a":{"x":1},"b":{"x":2}}"#),
            r#"{"a":{"x":1},"b":{"x":2}}"#
        );
    }

    #[test]
    fn whitespace_goes_and_members_are_sorted() {
        assert_eq!(
            canon(r#"{ "b": [1, 2, {"z": null, "a": true}], "a": "x" }"#),
            r#"{"a":"x","b":[1,2,{"a":true,"z":null}]}"#
        );
    }

    #[test]
    fn member_names_sort_by_utf16_code_units_as_in_rfc_8785() {
        // RFC 8785 §3.2.3's example: U+1F600 (surrogates D83D DE00) sorts before U+FB33,
        // although its UTF-8 bytes sort after.
        let input = r#"{
            "\u20ac": "Euro Sign",
            "\r": "Carriage Return",
            "\ufb33": "Hebrew Letter Dalet With Dagesh",
            "1": "One",
            "\ud83d\ude00": "Emoji: Grinning Face",
            "\u0080": "Control",
            "\u00f6": "Latin Small Letter O With Diaeresis"
        }"#;
        let expected = "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u{80}\":\"Control\",\
                        \"\u{f6}\":\"Latin Small Letter O With Diaeresis\",\"\u{20ac}\":\
                        \"Euro Sign\",\"\u{1f600}\":\"Emoji: Grinning Face\",\"\u{fb33}\":\
                        \"Hebrew Letter Dalet With Dagesh\"}";
        assert_eq!(canon(input), expected);
    }

    #[test]
    fn strings_escape_only_what_jcs_escapes() {
        let value = Value::String("q\"b\\\u{8}\u{c}\n\r\t\u{0}\u{1f}/é\u{2028}".into());
        assert_eq!(
            String::from_utf8(to_canonical(&value).unwrap()).unwrap(),
            "\"q\\\"b\\\\\\b\\f\\n\\r\\t\\u0000\\u001f/é\u{2028}\""
        );
    }

    #[test]
    fn integers_are_plain_and_bounded_and_floats_are_refused() {
        assert_eq!(
            canon("[0, -1, 9007199254740991]"),
            "[0,-1,9007199254740991]"
        );
        assert!(canonicalize(b"9007199254740992").is_err());
        assert!(canonicalize(b"-9007199254740992").is_err());
        assert!(canonicalize(b"1.5").is_err());
        assert!(canonicalize(b"1.0").is_err());
        assert!(canonicalize(b"1e3").is_err());
    }

    #[test]
    fn canonical_bytes_are_a_fixed_point() {
        let once = canonicalize(br#"{"b":1,  "a":[ "x" ]}"#).unwrap();
        assert!(is_canonical(&once));
        assert_eq!(canonicalize(&once).unwrap(), once);
        assert!(!is_canonical(br#"{"b":1,"a":["x"]}"#));
        assert!(
            !is_canonical(br#"{"a":1,"a":2}"#),
            "duplicate names are never canonical"
        );
        assert_eq!(
            digest_json(br#"{"a": 1}"#).unwrap(),
            digest_json(br#"{"a":1}"#).unwrap()
        );
    }
}
