//! Serde support for fixed-size byte arrays of any length, as compact bytes.

use serde::de::{Error as _, Visitor};
use serde::{Deserializer, Serializer};

pub fn serialize<S: Serializer, const N: usize>(v: &[u8; N], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_bytes(v)
}

pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(d: D) -> Result<[u8; N], D::Error> {
    struct V<const N: usize>;
    impl<'de, const N: usize> Visitor<'de> for V<N> {
        type Value = [u8; N];
        fn expecting(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
            write!(f, "{N} bytes")
        }
        fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
            v.try_into().map_err(|_| E::invalid_length(v.len(), &self))
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut out = [0u8; N];
            for (i, b) in out.iter_mut().enumerate() {
                *b = seq.next_element()?.ok_or_else(|| A::Error::invalid_length(i, &self))?;
            }
            if seq.next_element::<u8>()?.is_some() {
                return Err(A::Error::invalid_length(N + 1, &self));
            }
            Ok(out)
        }
    }
    d.deserialize_bytes(V::<N>)
}

/// For `Vec<u8>` fields: compact bytes instead of a sequence of integers.
pub mod vec {
    use serde::{Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let b: serde_bytes_like::ByteBuf = serde::Deserialize::deserialize(d)?;
        Ok(b.0)
    }

    mod serde_bytes_like {
        use serde::de::Visitor;
        pub struct ByteBuf(pub Vec<u8>);
        impl<'de> serde::Deserialize<'de> for ByteBuf {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> Visitor<'de> for V {
                    type Value = ByteBuf;
                    fn expecting(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
                        f.write_str("bytes")
                    }
                    fn visit_bytes<E>(self, v: &[u8]) -> Result<ByteBuf, E> {
                        Ok(ByteBuf(v.to_vec()))
                    }
                    fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<ByteBuf, E> {
                        Ok(ByteBuf(v))
                    }
                    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<ByteBuf, A::Error> {
                        let mut v = Vec::new();
                        while let Some(b) = seq.next_element()? {
                            v.push(b);
                        }
                        Ok(ByteBuf(v))
                    }
                }
                d.deserialize_byte_buf(V)
            }
        }
    }
}

/// Canonical binary encoding used for everything that is hashed or signed.
pub fn encode<T: serde::Serialize>(v: &T) -> Vec<u8> {
    postcard::to_allocvec(v).expect("in-memory encoding cannot fail")
}

/// Decodes, and accepts only the one canonical encoding of the value
/// (no trailing bytes, no over-long integers), so hashes and signatures
/// over the bytes and over the value always agree.
pub fn decode<T: serde::de::DeserializeOwned + serde::Serialize>(b: &[u8]) -> Result<T, crate::Error> {
    let (v, rest) = postcard::take_from_bytes(b).map_err(|_| crate::Error::Malformed("encoding"))?;
    if !rest.is_empty() {
        return Err(crate::Error::Malformed("trailing bytes"));
    }
    if encode(&v) != b {
        return Err(crate::Error::Malformed("non-canonical encoding"));
    }
    Ok(v)
}

/// For `Option<[u8; N]>` fields.
pub mod option {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    struct W<const N: usize>([u8; N]);
    impl<const N: usize> Serialize for W<N> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            super::serialize(&self.0, s)
        }
    }
    impl<'de, const N: usize> Deserialize<'de> for W<N> {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            super::deserialize(d).map(W)
        }
    }

    pub fn serialize<S: Serializer, const N: usize>(v: &Option<[u8; N]>, s: S) -> Result<S::Ok, S::Error> {
        v.map(W).serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(d: D) -> Result<Option<[u8; N]>, D::Error> {
        Ok(Option::<W<N>>::deserialize(d)?.map(|w| w.0))
    }
}
