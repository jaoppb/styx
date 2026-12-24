//! Where a fetched body waits until the sanity checks accept it.

use crate::domain::adlist::FetchError;

/// The media type a source declared for a body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentType(String);

impl ContentType {
    /// Wraps the value of a `Content-Type` header.
    #[must_use]
    pub const fn new(value: String) -> Self {
        Self(value)
    }

    /// Returns the media type without its parameters. The source controls the whole value, so
    /// this is the only part of it worth showing.
    #[must_use]
    pub fn essence(&self) -> &str {
        self.0.split(';').next().unwrap_or_default().trim()
    }

    /// Returns true for the media types of an HTML page, whatever their parameters.
    #[must_use]
    pub fn is_html(&self) -> bool {
        let essence = self.essence();
        essence.eq_ignore_ascii_case("text/html")
            || essence.eq_ignore_ascii_case("application/xhtml+xml")
    }
}

/// The body of one adlist while it is fetched, bounded in bytes as it grows.
///
/// The bound applies during the fetch and not after it, so a source that never stops
/// sending cannot exhaust memory.
#[derive(Debug)]
pub struct StagingBuffer {
    content_type: Option<ContentType>,
    bytes: Vec<u8>,
    byte_limit: usize,
}

impl StagingBuffer {
    /// Creates an empty buffer that holds at most `byte_limit` bytes.
    #[must_use]
    pub const fn new(content_type: Option<ContentType>, byte_limit: usize) -> Self {
        Self {
            content_type,
            bytes: Vec::new(),
            byte_limit,
        }
    }

    /// Appends a chunk of the body.
    ///
    /// # Errors
    ///
    /// Returns [`FetchError::BodyTooLarge`], and appends nothing, when the chunk would take
    /// the body past the limit.
    pub fn push(&mut self, chunk: &[u8]) -> Result<(), FetchError> {
        let room = self.byte_limit.saturating_sub(self.bytes.len());
        if chunk.len() > room {
            return Err(FetchError::BodyTooLarge {
                limit: self.byte_limit,
            });
        }
        self.bytes.extend_from_slice(chunk);
        Ok(())
    }

    /// Returns the media type the source declared, if any.
    #[must_use]
    pub const fn content_type(&self) -> Option<&ContentType> {
        self.content_type.as_ref()
    }

    /// Returns the body received so far.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_body_may_reach_the_limit_and_not_pass_it() {
        let mut buffer = StagingBuffer::new(None, 4);
        buffer.push(b"ab").unwrap();
        buffer.push(b"cd").unwrap();
        assert_eq!(
            buffer.push(b"e"),
            Err(FetchError::BodyTooLarge { limit: 4 })
        );
        assert_eq!(buffer.bytes(), b"abcd");
    }
}
