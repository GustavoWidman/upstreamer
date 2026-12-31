//! What `bench-origin` and `bench-forward` share: the head of the datagrams they exchange, and
//! runs of datagrams that cross the kernel in one call.

#[cfg(target_os = "linux")]
pub mod run;

/// The head of every datagram, big enough to tell each answer's place and small enough for the
/// smallest message of a load.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Head {
    /// The client that sent the message, so an answer given to another one is noticed.
    pub client: u32,
    pub round: u32,
    /// The message's place in its round or, where one message has several answers, the answer's.
    pub index: u16,
    /// The datagrams the message asks for. With 0 it comes back as it is.
    pub answers: u16,
    pub answer_bytes: u16,
}

impl Head {
    pub const LEN: usize = 14;

    pub fn read(datagram: &[u8]) -> Option<Head> {
        let head: &[u8; Head::LEN] = datagram.first_chunk()?;
        let short = |at: usize| u16::from_be_bytes([head[at], head[at + 1]]);
        let long = |at: usize| u32::from_be_bytes([head[at], head[at + 1], head[at + 2], head[at + 3]]);
        Some(Head { client: long(0), round: long(4), index: short(8), answers: short(10), answer_bytes: short(12) })
    }

    pub fn write(&self, datagram: &mut [u8]) {
        datagram[0..4].copy_from_slice(&self.client.to_be_bytes());
        datagram[4..8].copy_from_slice(&self.round.to_be_bytes());
        datagram[8..10].copy_from_slice(&self.index.to_be_bytes());
        datagram[10..12].copy_from_slice(&self.answers.to_be_bytes());
        datagram[12..14].copy_from_slice(&self.answer_bytes.to_be_bytes());
    }
}

/// Writes the datagrams `message` asks for into `run`, each with the message's head and its own
/// index, and returns their length; None where they fit no run.
pub fn answer(message: Head, run: &mut [u8]) -> Option<usize> {
    let each = usize::from(message.answer_bytes);
    let len = usize::from(message.answers) * each;
    if each < Head::LEN || len > run.len() {
        return None;
    }
    for (index, datagram) in run[..len].chunks_exact_mut(each).enumerate() {
        Head { index: index as u16, ..message }.write(datagram);
    }
    Some(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MESSAGE: Head = Head { client: 7, round: 1 << 30, index: 3, answers: 43, answer_bytes: 1400 };

    #[test]
    fn a_head_survives_the_trip() {
        let mut datagram = [0; 64];
        MESSAGE.write(&mut datagram);
        assert_eq!(Head::read(&datagram), Some(MESSAGE));
        assert_eq!(Head::read(&datagram[..Head::LEN - 1]), None);
    }

    #[test]
    fn each_answer_names_its_place() {
        let mut run = vec![0; 1 << 16];
        assert_eq!(answer(MESSAGE, &mut run), Some(43 * 1400));
        for (index, datagram) in run[..43 * 1400].chunks(1400).enumerate() {
            assert_eq!(Head::read(datagram), Some(Head { index: index as u16, ..MESSAGE }));
        }
        assert_eq!(answer(Head { answers: 60, ..MESSAGE }, &mut run), None);
        assert_eq!(answer(Head { answer_bytes: 4, ..MESSAGE }, &mut run), None);
    }
}
