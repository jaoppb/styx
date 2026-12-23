//! How much of a message a list of records takes, so that what a descent holds still fits the
//! one response it ends with.

use styx_proto::application::Encoder;
use styx_proto::{Message, ResourceRecord, MAX_TCP_MESSAGE_LEN};

/// Left free in a response for the OPT record the server adds to it.
const OPT_ROOM: usize = 512;

/// Whether `records` take at most `limit` octets of a message, names uncompressed.
pub(crate) fn records_fit<'a>(
    limit: usize,
    records: impl IntoIterator<Item = &'a ResourceRecord>,
) -> bool {
    let mut encoder = Encoder::new_canonical(limit);
    records
        .into_iter()
        .all(|record| encoder.encode_record(record).is_ok())
}

/// Whether `response` can be sent to a client over a stream, OPT record included.
pub(crate) fn response_fits(response: &Message) -> bool {
    Encoder::new(MAX_TCP_MESSAGE_LEN.saturating_sub(OPT_ROOM))
        .encode_message(response)
        .is_ok()
}
