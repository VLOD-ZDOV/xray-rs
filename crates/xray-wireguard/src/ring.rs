//! The memory under a TCP flow's pipes between its application and the stack.

/// `len` bytes, zero when new.
pub(crate) struct RingMemory(Box<[u8]>);

impl RingMemory {
    pub(crate) fn new(len: usize) -> Self {
        assert!(len != 0, "a ring has room");
        Self(vec![0; len].into_boxed_slice())
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_is_zero_when_new_and_keeps_what_is_written() {
        for len in [1, 4096, 16 * 1024 - 1, 16 * 1024, 200_000, 1024 * 1024] {
            let mut memory = RingMemory::new(len);
            assert_eq!(memory.len(), len);
            let bytes = memory.as_mut_slice();
            assert_eq!(bytes.len(), len);
            assert!(bytes.iter().all(|byte| *byte == 0));
            bytes.fill(0x5a);
            assert!(memory.as_mut_slice().iter().all(|byte| *byte == 0x5a));
        }
    }
}
