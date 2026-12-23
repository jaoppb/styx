//! How much of a message a list of records takes, so that what a descent holds still fits the
//! one response it ends with.

use styx_proto::application::Encoder;
use styx_proto::{Message, ResourceRecord, MAX_TCP_MESSAGE_LEN};

/// Left free in a response for the OPT record the server adds to it, which has no options.
const OPT_ROOM: usize = 11;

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

#[cfg(test)]
mod tests {
    use styx_proto::{
        Header, Name, Opcode, Opt, RData, RecordClass, RecordType, Ttl, UnknownRdata,
    };

    use super::*;

    /// A response of a header and one record, 23 octets without its RDATA.
    fn response_of(octets: usize) -> Message {
        let rtype = RecordType::from_u16(65_280);
        let rdata = UnknownRdata::new(rtype, vec![0; octets.saturating_sub(23)]);
        let mut response = Message::new(Header::new_query(0, Opcode::Query, false));
        response.answers.push(ResourceRecord::new(
            Name::root(),
            rtype,
            RecordClass::In,
            Ttl::from_secs(300),
            RData::Unknown(rdata),
        ));
        response
    }

    #[test]
    fn a_response_fits_up_to_the_octet_that_leaves_no_room_for_an_opt() {
        let largest = MAX_TCP_MESSAGE_LEN - OPT_ROOM;
        assert!(response_fits(&response_of(largest)));
        assert!(!response_fits(&response_of(largest + 1)));

        let mut sent = response_of(largest);
        sent.opt = Some(Opt::new(1232, 0, false, Vec::new()));
        let mut encoder = Encoder::new(MAX_TCP_MESSAGE_LEN);
        assert_eq!(encoder.encode_message(&sent), Ok(()));
        assert_eq!(encoder.buf.len(), MAX_TCP_MESSAGE_LEN);
    }
}
