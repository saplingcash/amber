//! A deterministic byte generator, so every lab run and every vector is reproducible.

use blake2b_simd::Params;

/// BLAKE2b in counter mode over a fixed seed. Not for real keys.
#[derive(Clone, Debug)]
pub struct DetRng {
    seed: [u8; 32],
    counter: u64,
}

impl DetRng {
    /// A generator for a label.
    pub fn new(label: &str) -> Self {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(
            Params::new()
                .hash_length(32)
                .personal(b"ZcashRecovLabRng")
                .hash(label.as_bytes())
                .as_bytes(),
        );
        Self { seed, counter: 0 }
    }

    /// The next 32 bytes.
    pub fn bytes32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(
            Params::new()
                .hash_length(32)
                .personal(b"ZcashRecovLabRng")
                .to_state()
                .update(&self.seed)
                .update(&self.counter.to_le_bytes())
                .finalize()
                .as_bytes(),
        );
        self.counter += 1;
        out
    }

    /// The next `n` bytes.
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut v = Vec::with_capacity(n + 32);
        while v.len() < n {
            v.extend_from_slice(&self.bytes32());
        }
        v.truncate(n);
        v
    }
}
