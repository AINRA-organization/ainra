// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Reading JSON that somebody else wrote: an object is an object and a word is a word, at every depth.
//!
//! serde's derived types take more than one spelling of the same value. A struct may also arrive as a list of its
//! members in order (`["A2","proof"]` for an authority), and a variant without data as an object (`{"A2":null}`), even
//! under `deny_unknown_fields`. No other implementation of this protocol reads either, so a passport an accredited
//! registrar had signed that way was valid here and `schema_violation` in the TypeScript and Python verifiers (D-133).
//! Everything a verifier is shown (passports, links, decision records, directories, and the bundles around them) is
//! decoded through this module. What a registrar or a witness is asked for at its own doors is plain serde: it signs its
//! own canonical form of what it understood, never the bytes it was sent.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use serde::de::{
    self, DeserializeOwned, DeserializeSeed, Deserializer, IntoDeserializer, MapAccess, SeqAccess,
    Visitor,
};

/// [`serde_json::from_slice`], strictly.
pub fn from_slice<T: DeserializeOwned>(bytes: &[u8]) -> serde_json::Result<T> {
    let mut d = serde_json::Deserializer::from_slice(bytes);
    let v = T::deserialize(Strict(&mut d))?;
    d.end().map(|()| v)
}

/// [`serde_json::from_str`], strictly.
pub fn from_str<T: DeserializeOwned>(text: &str) -> serde_json::Result<T> {
    from_slice(text.as_bytes())
}

/// [`serde_json::from_value`], strictly.
pub fn from_value<T: DeserializeOwned>(v: serde_json::Value) -> serde_json::Result<T> {
    T::deserialize(Strict(v))
}

/// Carries the rule down: around a deserializer, its visitors, and what they are handed next.
struct Strict<T>(T);

macro_rules! forward {
    ($($method:ident)*) => { $(
        fn $method<V: Visitor<'de>>(self, v: V) -> Result<V::Value, D::Error> {
            self.0.$method(Strict(v))
        }
    )* };
}

impl<'de, D: Deserializer<'de>> Deserializer<'de> for Strict<D> {
    type Error = D::Error;

    /// The rule for objects: a struct is read as a map and nothing else.
    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        v: V,
    ) -> Result<V::Value, D::Error> {
        self.0.deserialize_map(Strict(v))
    }

    /// The rule for words: a variant is its name and nothing else.
    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        v: V,
    ) -> Result<V::Value, D::Error> {
        let word = <String as serde::Deserialize>::deserialize(self.0)?;
        v.visit_enum(IntoDeserializer::<D::Error>::into_deserializer(word))
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        v: V,
    ) -> Result<V::Value, D::Error> {
        self.0.deserialize_unit_struct(name, Strict(v))
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        v: V,
    ) -> Result<V::Value, D::Error> {
        self.0.deserialize_newtype_struct(name, Strict(v))
    }

    fn deserialize_tuple<V: Visitor<'de>>(self, len: usize, v: V) -> Result<V::Value, D::Error> {
        self.0.deserialize_tuple(len, Strict(v))
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        len: usize,
        v: V,
    ) -> Result<V::Value, D::Error> {
        self.0.deserialize_tuple_struct(name, len, Strict(v))
    }

    forward! {
        deserialize_any deserialize_bool deserialize_i8 deserialize_i16 deserialize_i32 deserialize_i64
        deserialize_i128 deserialize_u8 deserialize_u16 deserialize_u32 deserialize_u64 deserialize_u128
        deserialize_f32 deserialize_f64 deserialize_char deserialize_str deserialize_string deserialize_bytes
        deserialize_byte_buf deserialize_option deserialize_unit deserialize_seq deserialize_map
        deserialize_identifier deserialize_ignored_any
    }

    fn is_human_readable(&self) -> bool {
        self.0.is_human_readable()
    }
}

macro_rules! visit {
    ($($method:ident: $t:ty,)*) => { $(
        fn $method<E: de::Error>(self, v: $t) -> Result<V::Value, E> {
            self.0.$method(v)
        }
    )* };
}

impl<'de, V: Visitor<'de>> Visitor<'de> for Strict<V> {
    type Value = V::Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.expecting(f)
    }

    visit! {
        visit_bool: bool, visit_i64: i64, visit_i128: i128, visit_u64: u64, visit_u128: u128, visit_f64: f64,
        visit_char: char, visit_str: &str, visit_borrowed_str: &'de str, visit_string: String,
        visit_bytes: &[u8], visit_borrowed_bytes: &'de [u8], visit_byte_buf: Vec<u8>,
    }

    fn visit_none<E: de::Error>(self) -> Result<V::Value, E> {
        self.0.visit_none()
    }

    fn visit_unit<E: de::Error>(self) -> Result<V::Value, E> {
        self.0.visit_unit()
    }

    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<V::Value, D::Error> {
        self.0.visit_some(Strict(d))
    }

    fn visit_newtype_struct<D: Deserializer<'de>>(self, d: D) -> Result<V::Value, D::Error> {
        self.0.visit_newtype_struct(Strict(d))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, a: A) -> Result<V::Value, A::Error> {
        self.0.visit_seq(Strict(a))
    }

    fn visit_map<A: MapAccess<'de>>(self, a: A) -> Result<V::Value, A::Error> {
        self.0.visit_map(Strict(a))
    }
}

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for Strict<S> {
    type Value = S::Value;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<S::Value, D::Error> {
        self.0.deserialize(Strict(d))
    }
}

impl<'de, A: SeqAccess<'de>> SeqAccess<'de> for Strict<A> {
    type Error = A::Error;

    fn next_element_seed<S: DeserializeSeed<'de>>(
        &mut self,
        seed: S,
    ) -> Result<Option<S::Value>, A::Error> {
        self.0.next_element_seed(Strict(seed))
    }

    fn size_hint(&self) -> Option<usize> {
        self.0.size_hint()
    }
}

impl<'de, A: MapAccess<'de>> MapAccess<'de> for Strict<A> {
    type Error = A::Error;

    fn next_key_seed<S: DeserializeSeed<'de>>(
        &mut self,
        seed: S,
    ) -> Result<Option<S::Value>, A::Error> {
        self.0.next_key_seed(seed)
    }

    fn next_value_seed<S: DeserializeSeed<'de>>(&mut self, seed: S) -> Result<S::Value, A::Error> {
        self.0.next_value_seed(Strict(seed))
    }

    fn size_hint(&self) -> Option<usize> {
        self.0.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use alloc::vec;
    use serde::Deserialize;
    use serde_json::{json, Value};

    #[derive(Debug, PartialEq, Deserialize)]
    enum Word {
        A1,
        A2,
    }

    #[derive(Debug, PartialEq, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Inner {
        word: Word,
        n: u64,
    }

    #[derive(Debug, PartialEq, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Outer {
        inner: Inner,
        many: Vec<Inner>,
        #[serde(default)]
        maybe: Option<Inner>,
        #[serde(default)]
        by_name: BTreeMap<String, Inner>,
        free: Value,
    }

    fn good() -> Value {
        let inner = json!({"word": "A2", "n": 7});
        json!({"inner": inner, "many": [inner, inner], "maybe": inner, "by_name": {"x": inner},
               "free": {"a": [1, {"A2": null}], "b": null}})
    }

    /// Every depth at which one of our types can hold another.
    const PLACES: [&str; 4] = ["/inner", "/many/1", "/maybe", "/by_name/x"];

    fn read(v: &Value) -> (bool, bool, bool) {
        let text = v.to_string();
        (
            from_value::<Outer>(v.clone()).is_ok(),
            from_str::<Outer>(&text).is_ok(),
            from_slice::<Outer>(text.as_bytes()).is_ok(),
        )
    }

    #[test]
    fn what_was_written_as_we_write_it_reads_as_before() {
        let v = good();
        let strict: Outer = from_value(v.clone()).expect("reads");
        assert_eq!(strict, serde_json::from_value(v.clone()).expect("reads"));
        assert_eq!(strict.free, v["free"]);
        assert_eq!(strict.many.len(), 2);
        assert_eq!(read(&v), (true, true, true));
        let mut without = v;
        without["maybe"] = Value::Null;
        without.as_object_mut().expect("object").remove("by_name");
        assert_eq!(read(&without), (true, true, true));
    }

    #[test]
    fn a_list_is_never_an_object_and_an_object_is_never_a_word() {
        for place in PLACES {
            for (what, other) in [
                ("the members as a list", json!(["A2", 7])),
                ("a word as an object", json!({"word": {"A2": null}, "n": 7})),
            ] {
                let mut v = good();
                *v.pointer_mut(place).expect("a place") = other;
                assert_eq!(read(&v), (false, false, false), "{what} at {place}");
                // The reason this module exists: serde alone reads both.
                assert!(
                    serde_json::from_value::<Outer>(v).is_ok(),
                    "{what} at {place}"
                );
            }
        }
        // The whole thing as a list, too.
        let v = good();
        let list = json!([v["inner"], v["many"], v["maybe"], v["by_name"], v["free"]]);
        assert_eq!(read(&list), (false, false, false));
        assert!(serde_json::from_value::<Outer>(list).is_ok());
    }

    #[test]
    fn everything_serde_refuses_is_still_refused() {
        for (place, bad) in [
            ("/inner", json!({"word": "A2", "n": 7, "extra": 1})),
            ("/inner", json!({"word": "A3", "n": 7})),
            ("/inner", json!({"word": "A2"})),
            ("/inner", json!({"word": "A2", "n": -1})),
            ("/inner", json!({"word": "A2", "n": 7.5})),
            ("/many", json!({"0": {"word": "A2", "n": 7}})),
            ("/many", Value::Null),
            ("/by_name", Value::Null),
        ] {
            let mut v = good();
            *v.pointer_mut(place).expect("a place") = bad;
            assert_eq!(read(&v), (false, false, false), "{place}");
        }
        assert!(from_str::<Outer>("{} {}").is_err());
        assert!(from_str::<Vec<u64>>("[1,2] 3").is_err());
        assert!(from_str::<Inner>(r#"{"word":"A1","n":1,"n":2}"#).is_err());
        assert_eq!(from_str::<Vec<u64>>(" [1,2] ").expect("reads"), vec![1, 2]);
    }
}
