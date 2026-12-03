//! The peer's QPACK encoder and decoder streams, as an endpoint without a dynamic table reads
//! them.

use bytes::Buf;

use super::prefix_int;
use crate::{buf::BufList, error::Code};

/// Which of the peer's QPACK streams instructions come on.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum InstructionStream {
    Encoder,
    Decoder,
}

/// Consumes the complete instructions at the front of `buf`, and returns the connection error
/// the first one that must be refused calls for. An instruction cut short stays in `buf`.
///
/// h3 advertises no dynamic table capacity, so it is 0 (RFC 9204 section 3.2.3), and never
/// refers to a dynamic table entry. Of the encoder stream's instructions only a Set Dynamic
/// Table Capacity of 0 is valid: the others add an entry, which a table of capacity 0 cannot
/// hold (section 3.2.2). Of the decoder stream's only a Stream Cancellation is: a Section
/// Acknowledgment or an Insert Count Increment refers to a dynamic table h3 never used
/// (sections 4.4.1 and 4.4.3).
pub(crate) fn check_instructions<B: Buf>(
    stream: InstructionStream,
    buf: &mut BufList<B>,
) -> Result<(), Code> {
    while buf.has_remaining() {
        let first = buf.chunk()[0];
        let (valid, prefix, error) = match stream {
            InstructionStream::Encoder => {
                (first & 0xe0 == 0x20, 5, Code::QPACK_ENCODER_STREAM_ERROR)
            }
            InstructionStream::Decoder => {
                (first & 0xc0 == 0x40, 6, Code::QPACK_DECODER_STREAM_ERROR)
            }
        };
        if !valid {
            return Err(error);
        }
        let mut cur = buf.cursor();
        let value = match prefix_int::decode(prefix, &mut cur) {
            Ok((_, value)) => value,
            Err(prefix_int::Error::UnexpectedEnd) => return Ok(()),
            Err(prefix_int::Error::Overflow) => return Err(error),
        };
        //= https://www.rfc-editor.org/rfc/rfc9204#section-4.3.1
        //# The decoder MUST treat a new dynamic table capacity
        //# value that exceeds this limit as a connection error of type
        //# QPACK_ENCODER_STREAM_ERROR.
        if stream == InstructionStream::Encoder && value != 0 {
            return Err(error);
        }
        let read = cur.position();
        buf.advance(read);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    fn check(stream: InstructionStream, bytes: &'static [u8]) -> (Result<(), Code>, usize) {
        let mut buf = BufList::from(Bytes::from_static(bytes));
        let result = check_instructions(stream, &mut buf);
        (result, buf.remaining())
    }

    #[test]
    fn a_capacity_of_zero_and_stream_cancellations_pass() {
        assert_eq!(
            check(InstructionStream::Encoder, &[0x20, 0x20]),
            (Ok(()), 0)
        );
        assert_eq!(
            check(InstructionStream::Decoder, &[0x41, 0x7f, 0x01]),
            (Ok(()), 0)
        );
    }

    #[test]
    fn an_instruction_cut_short_waits_for_the_rest() {
        assert_eq!(
            check(InstructionStream::Encoder, &[0x20, 0x3f]),
            (Ok(()), 1)
        );
        assert_eq!(
            check(InstructionStream::Decoder, &[0x7f, 0x80]),
            (Ok(()), 2)
        );
    }

    #[test]
    fn what_a_table_of_capacity_zero_cannot_take_is_refused() {
        let encoder = Err(Code::QPACK_ENCODER_STREAM_ERROR);
        // A capacity of 10,000,000,000; Insert With Name Reference; Insert With Literal Name;
        // Duplicate.
        for bytes in [
            &[0x3f, 0xe1, 0xc7, 0xaf, 0xa0, 0x25][..],
            &[0xc0, 0x00],
            &[0x40, 0x00],
            &[0x00],
        ] {
            assert_eq!(
                check_instructions(
                    InstructionStream::Encoder,
                    &mut BufList::from(Bytes::copy_from_slice(bytes))
                ),
                encoder,
                "{bytes:02x?}"
            );
        }
        let decoder = Err(Code::QPACK_DECODER_STREAM_ERROR);
        // Insert Count Increment of 0 and of 1; Section Acknowledgment.
        for bytes in [&[0x00][..], &[0x01], &[0x84]] {
            assert_eq!(
                check_instructions(
                    InstructionStream::Decoder,
                    &mut BufList::from(Bytes::copy_from_slice(bytes))
                ),
                decoder,
                "{bytes:02x?}"
            );
        }
    }
}
