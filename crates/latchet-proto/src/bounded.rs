//! Lists whose length is limited while they are read.
//!
//! A frame limits the bytes of a message, but many short entries take several
//! times their bytes in memory. A list that is too long is cut one entry past its
//! limit: the check that follows still sees that it was too long.

use std::fmt;
use std::marker::PhantomData;

use serde::de::{Deserialize, Deserializer, IgnoredAny, SeqAccess, Visitor};

struct List<T, const LIMIT: usize>(PhantomData<T>);

impl<'de, T: Deserialize<'de>, const LIMIT: usize> Visitor<'de> for List<T, LIMIT> {
    type Value = Vec<T>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a list")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut entries: A) -> Result<Self::Value, A::Error> {
        let mut list = Vec::new();
        while list.len() <= LIMIT {
            match entries.next_element()? {
                Some(entry) => list.push(entry),
                None => return Ok(list),
            }
        }
        while entries.next_element::<IgnoredAny>()?.is_some() {}
        Ok(list)
    }
}

/// Reads a list and keeps at most `LIMIT` entries and one more.
pub(crate) fn list<'de, D, T, const LIMIT: usize>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    deserializer.deserialize_seq(List::<T, LIMIT>(PhantomData))
}

/// [list] for a list that can be absent; null is not a list.
pub(crate) fn some_list<'de, D, T, const LIMIT: usize>(
    deserializer: D,
) -> Result<Option<Vec<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    list::<D, T, LIMIT>(deserializer).map(Some)
}

/// [list] for a list that can be absent or null.
pub(crate) fn optional_list<'de, D, T, const LIMIT: usize>(
    deserializer: D,
) -> Result<Option<Vec<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Optional<T, const LIMIT: usize>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>, const LIMIT: usize> Visitor<'de> for Optional<T, LIMIT> {
        type Value = Option<Vec<T>>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a list or null")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D: Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> Result<Self::Value, D::Error> {
            some_list::<D, T, LIMIT>(deserializer)
        }
    }

    deserializer.deserialize_option(Optional::<T, LIMIT>(PhantomData))
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    #[derive(Debug, Deserialize)]
    struct Lists {
        #[serde(deserialize_with = "super::list::<_, _, 2>")]
        always: Vec<u8>,
        #[serde(default, deserialize_with = "super::optional_list::<_, _, 2>")]
        sometimes: Option<Vec<u8>>,
    }

    #[test]
    fn a_list_is_cut_one_entry_past_its_limit() {
        let read = |text| serde_json::from_str::<Lists>(text).unwrap();
        assert_eq!(read(r#"{"always":[1,2]}"#).always, [1, 2]);
        assert_eq!(read(r#"{"always":[1,2,3,4,"x"]}"#).always, [1, 2, 3]);
        assert_eq!(read(r#"{"always":[]}"#).sometimes, None);
        assert_eq!(read(r#"{"always":[],"sometimes":null}"#).sometimes, None);
        let long = read(r#"{"always":[],"sometimes":[1,2,3,4]}"#).sometimes;
        assert_eq!(long.unwrap(), [1, 2, 3]);
        assert!(serde_json::from_str::<Lists>(r#"{"always":null}"#).is_err());
    }
}
