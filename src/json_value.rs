//! Read JSON objects with literal string keys when serde_json's `raw_value` is enabled.

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use std::fmt;

pub(crate) fn from_str_last_wins(text: &str) -> serde_json::Result<Value> {
    serde_json::from_str::<JsonValue<false>>(text).map(|value| value.0)
}

pub(crate) fn from_slice_unique(bytes: &[u8]) -> serde_json::Result<Value> {
    serde_json::from_slice::<JsonValue<true>>(bytes).map(|value| value.0)
}

struct JsonValue<const REJECT_DUPLICATES: bool>(Value);

impl<'de, const REJECT_DUPLICATES: bool> Deserialize<'de> for JsonValue<REJECT_DUPLICATES> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(ValueVisitor::<REJECT_DUPLICATES>)
    }
}

struct ValueVisitor<const REJECT_DUPLICATES: bool>;

impl<'de, const REJECT_DUPLICATES: bool> Visitor<'de> for ValueVisitor<REJECT_DUPLICATES> {
    type Value = JsonValue<REJECT_DUPLICATES>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if REJECT_DUPLICATES {
            f.write_str("JSON without duplicate keys")
        } else {
            f.write_str("JSON")
        }
    }

    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
        let mut map = Map::new();
        // A String key bypasses Value's special handling of the first key.
        while let Some((key, value)) = access.next_entry::<String, Self::Value>()? {
            let replaced = map.insert(key, value.0);
            if REJECT_DUPLICATES && replaced.is_some() {
                return Err(de::Error::custom("duplicate key"));
            }
        }
        Ok(JsonValue(Value::Object(map)))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = access.next_element::<Self::Value>()? {
            values.push(value.0);
        }
        Ok(JsonValue(Value::Array(values)))
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
        Ok(JsonValue(Value::Bool(value)))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
        Ok(JsonValue(Value::from(value)))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
        Ok(JsonValue(Value::from(value)))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Self::Value, E> {
        Number::from_f64(value)
            .map(|number| JsonValue(Value::Number(number)))
            .ok_or_else(|| de::Error::custom("invalid number"))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        Ok(JsonValue(Value::String(value.into())))
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
        Ok(JsonValue(Value::String(value)))
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(JsonValue(Value::Null))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(JsonValue(Value::Null))
    }
}

#[cfg(test)]
mod tests {
    use super::{from_slice_unique, from_str_last_wins};
    use serde_json::{json, Value};

    #[test]
    fn reads_literal_keys_at_every_depth() {
        let text = r#"{"$serde_json::private::RawValue":"null","nested":[{"$serde_json::private::RawValue":42}]}"#;
        let expected = json!({
            "$serde_json::private::RawValue": "null",
            "nested": [{ "$serde_json::private::RawValue": 42 }],
        });
        assert_eq!(from_str_last_wins(text).unwrap(), expected);
        assert_eq!(from_slice_unique(text.as_bytes()).unwrap(), expected);
    }

    #[test]
    fn applies_the_duplicate_key_policy_recursively() {
        for (text, expected) in [
            (r#"{"same":false,"\u0073ame":true}"#, json!({ "same": true })),
            (
                r#"[{"nested":{"same":false,"same":true}}]"#,
                json!([{ "nested": { "same": true } }]),
            ),
        ] {
            assert_eq!(from_str_last_wins(text).unwrap(), expected);
            let error = from_slice_unique(text.as_bytes()).unwrap_err();
            assert!(error.to_string().starts_with("duplicate key at line 1 column "));
        }
    }

    #[test]
    fn retains_serde_json_number_and_unicode_conversion() {
        let text = r#"["\uD83D\uDE80",-0.0,1e-300,1.234567890123456789012345,18446744073709551616,18446744073709551615,-9223372036854775808]"#;
        let expected: Value = serde_json::from_str(text).unwrap();
        assert_eq!(from_str_last_wins(text).unwrap(), expected);
        assert_eq!(from_slice_unique(text.as_bytes()).unwrap(), expected);
    }

    #[test]
    fn preserves_negative_zero_bits() {
        let expected = serde_json::from_str::<Value>("-0.0")
            .unwrap()
            .as_f64()
            .unwrap()
            .to_bits();
        let settings = from_str_last_wins("-0.0").unwrap();
        let archive = from_slice_unique(b"-0.0").unwrap();
        assert_eq!(settings.as_f64().unwrap().to_bits(), expected);
        assert_eq!(archive.as_f64().unwrap().to_bits(), expected);
    }

    #[test]
    fn rejects_invalid_input_even_in_a_replaced_value() {
        for text in [
            r#"{"\uDC00":0}"#,
            r#"{"same":"\uD800","same":"valid"}"#,
            r#"{"same":01,"same":1}"#,
            r#"{"same":1e999,"same":0}"#,
            "{} true",
        ] {
            assert!(serde_json::from_str::<Value>(text).is_err(), "{text}");
            assert!(from_str_last_wins(text).is_err(), "{text}");
            assert!(from_slice_unique(text.as_bytes()).is_err(), "{text}");
        }
    }

    #[test]
    fn retains_serde_json_nesting_limit() {
        for (depth, accepted) in [(127, true), (128, false)] {
            let text = format!("{}null{}", "[".repeat(depth), "]".repeat(depth));
            assert_eq!(serde_json::from_str::<Value>(&text).is_ok(), accepted);
            assert_eq!(from_str_last_wins(&text).is_ok(), accepted);
            assert_eq!(from_slice_unique(text.as_bytes()).is_ok(), accepted);
        }
    }
}
