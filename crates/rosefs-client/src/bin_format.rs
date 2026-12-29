//! The encoding of `state.bin` and `state.log`, for `serde`.
//!
//! It is that of the bincode 1 library, which wrote these files at first and is
//! no longer maintained: values one after another without names or types,
//! numbers little-endian in their full size, lengths as `u64`, enum variants as
//! `u32`, options with a byte 0 or 1 in front. What was written has to be read
//! as the same type; bytes after it are ignored.

use std::fmt::{self, Display};

use serde::{
    Deserialize, Serialize,
    de::{self, DeserializeSeed, IntoDeserializer, Visitor},
    ser,
};

#[derive(Debug, PartialEq)]
pub struct Error(String);

impl Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl ser::Error for Error {
    fn custom<T: Display>(msg: T) -> Self {
        Error(msg.to_string())
    }
}

impl de::Error for Error {
    fn custom<T: Display>(msg: T) -> Self {
        Error(msg.to_string())
    }
}

type Result<T> = std::result::Result<T, Error>;

pub fn serialize<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serialize_as(u32::MAX, value)
}

pub fn deserialize<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T> {
    deserialize_as(u32::MAX, bytes)
}

/// Without the fields that were added after `format`.
pub fn serialize_as<T: Serialize>(format: u32, value: &T) -> Result<Vec<u8>> {
    let mut w = Writer(Vec::new(), format);
    value.serialize(&mut w)?;
    Ok(w.0)
}

/// `bytes` were written in `format`: fields added later get their default.
pub fn deserialize_as<'a, T: Deserialize<'a>>(format: u32, bytes: &'a [u8]) -> Result<T> {
    T::deserialize(&mut Reader(bytes, format))
}

/// `#[serde(with = "added_in_7")]`: a field of a struct that format 6 lacks.
pub mod added_in_7 {
    use super::*;

    /// Tells the field from others: the encoding knows no names.
    pub(super) const NAME: &str = "added in format 7";
    pub(super) const FORMAT: u32 = 7;

    pub fn serialize<S: ser::Serializer, T: Serialize>(value: &T, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_newtype_struct(NAME, value)
    }

    pub fn deserialize<'de, D: de::Deserializer<'de>, T: Deserialize<'de> + Default>(d: D) -> std::result::Result<T, D::Error> {
        struct Field<T>(std::marker::PhantomData<T>);

        impl<'de, T: Deserialize<'de> + Default> Visitor<'de> for Field<T> {
            type Value = T;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str(NAME)
            }

            fn visit_unit<E>(self) -> std::result::Result<T, E> {
                Ok(T::default())
            }

            fn visit_newtype_struct<D: de::Deserializer<'de>>(self, d: D) -> std::result::Result<T, D::Error> {
                T::deserialize(d)
            }
        }

        d.deserialize_newtype_struct(NAME, Field(std::marker::PhantomData))
    }
}

/// With the format to write.
struct Writer(Vec<u8>, u32);

impl Writer {
    fn len(&mut self, len: usize) {
        self.0.extend_from_slice(&(len as u64).to_le_bytes());
    }

    fn known_len(&mut self, len: Option<usize>) -> Result<&mut Self> {
        self.len(len.ok_or_else(|| Error("length not known in advance".into()))?);
        Ok(self)
    }

    fn variant(&mut self, index: u32) -> &mut Self {
        self.0.extend_from_slice(&index.to_le_bytes());
        self
    }
}

macro_rules! write_numbers {
    ($($method:ident: $type:ty),*) => {$(
        fn $method(self, v: $type) -> Result<()> {
            self.0.extend_from_slice(&v.to_le_bytes());
            Ok(())
        }
    )*};
}

impl ser::Serializer for &mut Writer {
    type Ok = ();
    type Error = Error;
    type SerializeSeq = Self;
    type SerializeTuple = Self;
    type SerializeTupleStruct = Self;
    type SerializeTupleVariant = Self;
    type SerializeMap = Self;
    type SerializeStruct = Self;
    type SerializeStructVariant = Self;

    write_numbers!(
        serialize_i8: i8, serialize_i16: i16, serialize_i32: i32, serialize_i64: i64,
        serialize_u8: u8, serialize_u16: u16, serialize_u32: u32, serialize_u64: u64,
        serialize_f32: f32, serialize_f64: f64
    );

    fn serialize_bool(self, v: bool) -> Result<()> {
        self.serialize_u8(v as u8)
    }

    fn serialize_char(self, v: char) -> Result<()> {
        self.0.extend_from_slice(v.encode_utf8(&mut [0; 4]).as_bytes());
        Ok(())
    }

    fn serialize_str(self, v: &str) -> Result<()> {
        self.serialize_bytes(v.as_bytes())
    }

    fn serialize_bytes(self, v: &[u8]) -> Result<()> {
        self.len(v.len());
        self.0.extend_from_slice(v);
        Ok(())
    }

    fn serialize_none(self) -> Result<()> {
        self.serialize_u8(0)
    }

    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<()> {
        self.0.push(1);
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<()> {
        Ok(())
    }

    fn serialize_unit_struct(self, _: &'static str) -> Result<()> {
        Ok(())
    }

    fn serialize_unit_variant(self, _: &'static str, index: u32, _: &'static str) -> Result<()> {
        self.variant(index);
        Ok(())
    }

    fn serialize_newtype_struct<T: Serialize + ?Sized>(self, name: &'static str, value: &T) -> Result<()> {
        if name == added_in_7::NAME && self.1 < added_in_7::FORMAT { Ok(()) } else { value.serialize(self) }
    }

    fn serialize_newtype_variant<T: Serialize + ?Sized>(self, _: &'static str, index: u32, _: &'static str, value: &T) -> Result<()> {
        value.serialize(self.variant(index))
    }

    fn serialize_seq(self, len: Option<usize>) -> Result<Self> {
        self.known_len(len)
    }

    fn serialize_tuple(self, _: usize) -> Result<Self> {
        Ok(self)
    }

    fn serialize_tuple_struct(self, _: &'static str, _: usize) -> Result<Self> {
        Ok(self)
    }

    fn serialize_tuple_variant(self, _: &'static str, index: u32, _: &'static str, _: usize) -> Result<Self> {
        Ok(self.variant(index))
    }

    fn serialize_map(self, len: Option<usize>) -> Result<Self> {
        self.known_len(len)
    }

    fn serialize_struct(self, _: &'static str, _: usize) -> Result<Self> {
        Ok(self)
    }

    fn serialize_struct_variant(self, _: &'static str, index: u32, _: &'static str, _: usize) -> Result<Self> {
        Ok(self.variant(index))
    }

    fn is_human_readable(&self) -> bool {
        false
    }
}

macro_rules! write_parts {
    ($($trait:ident::$method:ident($($key:ty)?)),*) => {$(
        impl ser::$trait for &mut Writer {
            type Ok = ();
            type Error = Error;

            fn $method<T: Serialize + ?Sized>(&mut self, $(_: $key,)? value: &T) -> Result<()> {
                value.serialize(&mut **self)
            }

            fn end(self) -> Result<()> {
                Ok(())
            }
        }
    )*};
}

write_parts!(
    SerializeSeq::serialize_element(), SerializeTuple::serialize_element(), SerializeTupleStruct::serialize_field(),
    SerializeTupleVariant::serialize_field(), SerializeStruct::serialize_field(&'static str),
    SerializeStructVariant::serialize_field(&'static str)
);

impl ser::SerializeMap for &mut Writer {
    type Ok = ();
    type Error = Error;

    fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<()> {
        key.serialize(&mut **self)
    }

    fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<()> {
        value.serialize(&mut **self)
    }

    fn end(self) -> Result<()> {
        Ok(())
    }
}

/// What is left to read. Lengths in it are not trusted: nothing is reserved
/// for more than there is. With the format it is in.
struct Reader<'a>(&'a [u8], u32);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(len).ok_or_else(|| Error("unexpected end".into()))?;
        self.0 = rest;
        Ok(taken)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().unwrap())
    }

    fn len(&mut self) -> Result<usize> {
        usize::try_from(u64::from_le_bytes(self.array()?)).map_err(de::Error::custom)
    }

    fn bytes(&mut self) -> Result<&'a [u8]> {
        let len = self.len()?;
        self.take(len)
    }

    fn str(&mut self) -> Result<&'a str> {
        std::str::from_utf8(self.bytes()?).map_err(de::Error::custom)
    }

    /// 0 or 1.
    fn flag(&mut self) -> Result<bool> {
        match self.array()? {
            [0] => Ok(false),
            [1] => Ok(true),
            [n] => Err(Error(format!("{n} is neither 0 nor 1"))),
        }
    }
}

macro_rules! read_numbers {
    ($($method:ident: $type:ty, $visit:ident);*) => {$(
        fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
            visitor.$visit(<$type>::from_le_bytes(self.array()?))
        }
    )*};
}

macro_rules! not_supported {
    ($($method:ident),*) => {$(
        fn $method<V: Visitor<'de>>(self, _: V) -> Result<V::Value> {
            Err(Error("the encoding does not tell types".into()))
        }
    )*};
}

impl<'de> de::Deserializer<'de> for &mut Reader<'de> {
    type Error = Error;

    read_numbers!(
        deserialize_i8: i8, visit_i8; deserialize_i16: i16, visit_i16; deserialize_i32: i32, visit_i32;
        deserialize_i64: i64, visit_i64; deserialize_u8: u8, visit_u8; deserialize_u16: u16, visit_u16;
        deserialize_u32: u32, visit_u32; deserialize_u64: u64, visit_u64; deserialize_f32: f32, visit_f32;
        deserialize_f64: f64, visit_f64
    );

    not_supported!(deserialize_any, deserialize_identifier, deserialize_ignored_any);

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_bool(self.flag()?)
    }

    fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        // The first byte tells the length.
        let len = match self.0.first() {
            Some(0xf0..) => 4,
            Some(0xe0..) => 3,
            Some(0xc0..) => 2,
            _ => 1,
        };
        let s = std::str::from_utf8(self.take(len)?).map_err(<Error as de::Error>::custom)?;
        visitor.visit_char(s.chars().next().unwrap())
    }

    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_borrowed_str(self.str()?)
    }

    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        self.deserialize_str(visitor)
    }

    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_borrowed_bytes(self.bytes()?)
    }

    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        self.deserialize_bytes(visitor)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        if self.flag()? { visitor.visit_some(self) } else { visitor.visit_none() }
    }

    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_unit()
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(self, _: &'static str, visitor: V) -> Result<V::Value> {
        visitor.visit_unit()
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(self, name: &'static str, visitor: V) -> Result<V::Value> {
        if name == added_in_7::NAME && self.1 < added_in_7::FORMAT {
            visitor.visit_unit()
        } else {
            visitor.visit_newtype_struct(self)
        }
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        let left = self.len()?;
        visitor.visit_seq(Parts { reader: self, left })
    }

    fn deserialize_tuple<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value> {
        visitor.visit_seq(Parts { reader: self, left: len })
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(self, _: &'static str, len: usize, visitor: V) -> Result<V::Value> {
        self.deserialize_tuple(len, visitor)
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        let left = self.len()?;
        visitor.visit_map(Parts { reader: self, left })
    }

    fn deserialize_struct<V: Visitor<'de>>(self, _: &'static str, fields: &'static [&'static str], visitor: V) -> Result<V::Value> {
        self.deserialize_tuple(fields.len(), visitor)
    }

    fn deserialize_enum<V: Visitor<'de>>(self, _: &'static str, _: &'static [&'static str], visitor: V) -> Result<V::Value> {
        visitor.visit_enum(self)
    }

    fn is_human_readable(&self) -> bool {
        false
    }
}

/// The next `left` elements (or pairs of key and value).
struct Parts<'r, 'de> {
    reader: &'r mut Reader<'de>,
    left: usize,
}

impl Parts<'_, '_> {
    fn next(&mut self) -> bool {
        let more = self.left > 0;
        self.left -= more as usize;
        more
    }

    /// `serde` reserves memory for that many.
    fn hint(&self) -> Option<usize> {
        Some(self.left.min(self.reader.0.len()))
    }
}

impl<'de> de::SeqAccess<'de> for Parts<'_, 'de> {
    type Error = Error;

    fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>> {
        if self.next() { seed.deserialize(&mut *self.reader).map(Some) } else { Ok(None) }
    }

    fn size_hint(&self) -> Option<usize> {
        self.hint()
    }
}

impl<'de> de::MapAccess<'de> for Parts<'_, 'de> {
    type Error = Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>> {
        if self.next() { seed.deserialize(&mut *self.reader).map(Some) } else { Ok(None) }
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value> {
        seed.deserialize(&mut *self.reader)
    }

    fn size_hint(&self) -> Option<usize> {
        self.hint()
    }
}

impl<'de> de::EnumAccess<'de> for &mut Reader<'de> {
    type Error = Error;
    type Variant = Self;

    fn variant_seed<V: DeserializeSeed<'de>>(self, seed: V) -> Result<(V::Value, Self)> {
        let index = u32::from_le_bytes(self.array()?);
        let value = seed.deserialize(IntoDeserializer::<Error>::into_deserializer(index))?;
        Ok((value, self))
    }
}

impl<'de> de::VariantAccess<'de> for &mut Reader<'de> {
    type Error = Error;

    fn unit_variant(self) -> Result<()> {
        Ok(())
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value> {
        seed.deserialize(self)
    }

    fn tuple_variant<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value> {
        de::Deserializer::deserialize_tuple(self, len, visitor)
    }

    fn struct_variant<V: Visitor<'de>>(self, fields: &'static [&'static str], visitor: V) -> Result<V::Value> {
        de::Deserializer::deserialize_tuple(self, fields.len(), visitor)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
    enum Kind {
        Unit,
        New(u16),
        Tuple(u8, bool),
        Struct { a: Option<i64>, b: String },
    }

    #[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
    struct Id(u32);

    #[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
    struct Everything {
        kinds: Vec<Kind>,
        id: Id,
        map: BTreeMap<String, (i8, f64)>,
        letters: [char; 3],
        none: Option<u8>,
        unit: (),
    }

    fn sample() -> Everything {
        Everything {
            kinds: vec![Kind::Unit, Kind::New(0x102), Kind::Tuple(9, true), Kind::Struct { a: Some(-2), b: "я".into() }],
            id: Id(7),
            map: BTreeMap::from([("k".to_string(), (-1, 1.5))]),
            letters: ['a', 'я', '😀'],
            none: None,
            unit: (),
        }
    }

    /// As written by bincode 1.3.3.
    const SAMPLE: &str = "0400000000000000000000000100000002010200000009010300000001feffffffffffffff0200000000000000d18f07000000010000000000000001000000000000006bff000000000000f83f61d18ff09f988000";

    #[test]
    fn encoding_is_that_of_bincode_1() {
        assert_eq!(hex::encode(serialize(&sample()).unwrap()), SAMPLE);
        let mut bytes = hex::decode(SAMPLE).unwrap();
        assert_eq!(deserialize::<Everything>(&bytes).unwrap(), sample());
        bytes.push(1);
        assert_eq!(deserialize::<Everything>(&bytes).unwrap(), sample(), "more may follow");
    }

    /// Damaged files are an error, neither a panic nor a lot of memory.
    #[test]
    fn damaged_data_is_refused() {
        let good = serialize(&sample()).unwrap();
        for len in 0..good.len() {
            assert!(deserialize::<Everything>(&good[..len]).is_err(), "{len}");
        }
        for i in 0..good.len() {
            for bit in 0..8 {
                let mut bytes = good.clone();
                bytes[i] ^= 1 << bit;
                let _ = deserialize::<Everything>(&bytes);
            }
        }
        assert!(deserialize::<bool>(&[2]).is_err());
        assert!(deserialize::<Option<u8>>(&[2, 0]).is_err());
        assert!(deserialize::<Kind>(&[4, 0, 0, 0]).is_err());
        assert!(deserialize::<String>(&[1, 0, 0, 0, 0, 0, 0, 0, 0xff]).is_err());
        assert!(deserialize::<String>(&[0xff; 20]).is_err());
        assert!(deserialize::<Vec<u64>>(&[0xff; 20]).is_err());
    }
}
