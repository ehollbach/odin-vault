//! Pure `no_std` SHA-512, GF(2^255 - 19), Ed25519 (RFC 8032), and Curve25519 decompression check.

const K512: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

const H512_0: [u64; 8] = [
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
];

pub struct Sha512 {
    state: [u64; 8],
    buf: [u8; 128],
    buf_len: usize,
    total_len: u128,
}

impl Default for Sha512 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha512 {
    pub const fn new() -> Self {
        Self {
            state: H512_0,
            buf: [0u8; 128],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u128);
        let mut offset = 0;
        if self.buf_len > 0 {
            let take = (128 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            offset += take;
            if self.buf_len == 128 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while offset + 128 <= data.len() {
            let mut block = [0u8; 128];
            block.copy_from_slice(&data[offset..offset + 128]);
            self.compress(&block);
            offset += 128;
        }
        if offset < data.len() {
            let rem = data.len() - offset;
            self.buf[..rem].copy_from_slice(&data[offset..]);
            self.buf_len = rem;
        }
    }

    pub fn finalize(mut self) -> [u8; 64] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 112 {
            for b in &mut self.buf[self.buf_len..128] {
                *b = 0;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..112] {
            *b = 0;
        }
        self.buf[112..128].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 64];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 128]) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes([
                block[i * 8],
                block[i * 8 + 1],
                block[i * 8 + 2],
                block[i * 8 + 3],
                block[i * 8 + 4],
                block[i * 8 + 5],
                block[i * 8 + 6],
                block[i * 8 + 7],
            ]);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K512[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(data);
    h.finalize()
}

// ---- Field GF(2^255 - 19) using 5x51-bit limbs ----

const MASK51: u64 = (1u64 << 51) - 1;
const P0: u64 = (1u64 << 51) - 19;
const P14: u64 = MASK51;

#[derive(Clone, Copy)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    fn from_bytes(bytes: &[u8; 32]) -> Self {
        let load8 = |off: usize| -> u64 {
            u64::from_le_bytes([
                bytes[off],
                bytes[off + 1],
                bytes[off + 2],
                bytes[off + 3],
                bytes[off + 4],
                bytes[off + 5],
                bytes[off + 6],
                bytes[off + 7],
            ])
        };
        let t0 = load8(0);
        let t1 = load8(6) >> 3;
        let t2 = load8(12) >> 6;
        let t3 = load8(19) >> 1;
        let t4 = (load8(24) >> 12) & MASK51;
        Self([t0 & MASK51, t1 & MASK51, t2 & MASK51, t3 & MASK51, t4]).reduce()
    }

    fn reduce(mut self) -> Self {
        let mut c0 = self.0[0];
        let mut c1 = self.0[1];
        let mut c2 = self.0[2];
        let mut c3 = self.0[3];
        let mut c4 = self.0[4];

        for _ in 0..2 {
            c1 += c0 >> 51;
            c0 &= MASK51;
            c2 += c1 >> 51;
            c1 &= MASK51;
            c3 += c2 >> 51;
            c2 &= MASK51;
            c4 += c3 >> 51;
            c3 &= MASK51;
            c0 += (c4 >> 51) * 19;
            c4 &= MASK51;
        }

        self.0 = [c0, c1, c2, c3, c4];
        self
    }

    fn canonical(self) -> Self {
        let mut h = self.reduce();
        // Conditionally subtract p = 2^255 - 19: compute h + 19 and check carry out of bit 255.
        let mut q = h.0[0] + 19;
        q = h.0[1] + (q >> 51);
        q = h.0[2] + (q >> 51);
        q = h.0[3] + (q >> 51);
        q = h.0[4] + (q >> 51);
        let mask = ((q >> 51) & 1).wrapping_neg(); // 0 or u64::MAX

        let mut c = h.0[0] + (19 & mask);
        h.0[0] = c & MASK51;
        c >>= 51;
        for i in 1..5 {
            c += h.0[i];
            h.0[i] = c & MASK51;
            c >>= 51;
        }
        // If overflowed bit 255 (q >= 2^255), subtract 2^255 (which already masked in h.0[4]!).
        // Wait: if h < p, mask == 0, h unchanged. If h >= p, h + 19 >= 2^255, so (h + 19) mod 2^255 == h - p!
        let _ = (P0, P14);
        h
    }

    fn to_bytes(self) -> [u8; 32] {
        let h = self.canonical().0;
        let mut s = [0u8; 32];
        // Pack 5 x 51-bit limbs into 256-bit little-endian.
        s[0] = h[0] as u8;
        s[1] = (h[0] >> 8) as u8;
        s[2] = (h[0] >> 16) as u8;
        s[3] = (h[0] >> 24) as u8;
        s[4] = (h[0] >> 32) as u8;
        s[5] = (h[0] >> 40) as u8;
        s[6] = ((h[0] >> 48) | (h[1] << 3)) as u8;
        s[7] = (h[1] >> 5) as u8;
        s[8] = (h[1] >> 13) as u8;
        s[9] = (h[1] >> 21) as u8;
        s[10] = (h[1] >> 29) as u8;
        s[11] = (h[1] >> 37) as u8;
        s[12] = ((h[1] >> 45) | (h[2] << 6)) as u8;
        s[13] = (h[2] >> 2) as u8;
        s[14] = (h[2] >> 10) as u8;
        s[15] = (h[2] >> 18) as u8;
        s[16] = (h[2] >> 26) as u8;
        s[17] = (h[2] >> 34) as u8;
        s[18] = (h[2] >> 42) as u8;
        s[19] = ((h[2] >> 50) | (h[3] << 1)) as u8;
        s[20] = (h[3] >> 7) as u8;
        s[21] = (h[3] >> 15) as u8;
        s[22] = (h[3] >> 23) as u8;
        s[23] = (h[3] >> 31) as u8;
        s[24] = (h[3] >> 39) as u8;
        s[25] = ((h[3] >> 47) | (h[4] << 4)) as u8;
        s[26] = (h[4] >> 4) as u8;
        s[27] = (h[4] >> 12) as u8;
        s[28] = (h[4] >> 20) as u8;
        s[29] = (h[4] >> 28) as u8;
        s[30] = (h[4] >> 36) as u8;
        s[31] = (h[4] >> 44) as u8;
        s
    }

    fn is_zero(self) -> bool {
        self.canonical().0 == [0, 0, 0, 0, 0]
    }

    fn eq_mod_p(self, other: Self) -> bool {
        self.canonical().0 == other.canonical().0
    }

    fn add(self, rhs: Self) -> Self {
        Self([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
        .reduce()
    }

    fn sub(self, rhs: Self) -> Self {
        let a = self.canonical();
        let b = rhs.canonical();
        Self([
            a.0[0] + 2 * P0 - b.0[0],
            a.0[1] + 2 * P14 - b.0[1],
            a.0[2] + 2 * P14 - b.0[2],
            a.0[3] + 2 * P14 - b.0[3],
            a.0[4] + 2 * P14 - b.0[4],
        ])
        .reduce()
    }

    fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    fn mul(self, rhs: Self) -> Self {
        let a = self.reduce().0;
        let b = rhs.reduce().0;
        let a0 = a[0] as u128;
        let a1 = a[1] as u128;
        let a2 = a[2] as u128;
        let a3 = a[3] as u128;
        let a4 = a[4] as u128;
        let b0 = b[0] as u128;
        let b1 = b[1] as u128;
        let b2 = b[2] as u128;
        let b3 = b[3] as u128;
        let b4 = b[4] as u128;

        let b1_19 = b1 * 19;
        let b2_19 = b2 * 19;
        let b3_19 = b3 * 19;
        let b4_19 = b4 * 19;

        let mut c0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let mut c1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let mut c2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
        let mut c3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
        let mut c4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

        let m = MASK51 as u128;
        c1 += c0 >> 51;
        c0 &= m;
        c2 += c1 >> 51;
        c1 &= m;
        c3 += c2 >> 51;
        c2 &= m;
        c4 += c3 >> 51;
        c3 &= m;
        c0 += (c4 >> 51) * 19;
        c4 &= m;
        c1 += c0 >> 51;
        c0 &= m;

        Self([c0 as u64, c1 as u64, c2 as u64, c3 as u64, c4 as u64])
    }

    fn sq(self) -> Self {
        self.mul(self)
    }

    fn sq_n(self, n: usize) -> Self {
        let mut r = self;
        for _ in 0..n {
            r = r.sq();
        }
        r
    }

    /// `self^((p - 5) / 8) = self^(2^252 - 3)`
    fn pow22523(self) -> Self {
        let t0 = self.sq();
        let t1 = t0.sq_n(2);
        let t2 = self.mul(t1);
        let t3 = t0.mul(t2);
        let t4 = t3.sq();
        let t5 = t2.mul(t4);
        let t6 = t5.sq_n(5);
        let t7 = t6.mul(t5);
        let t8 = t7.sq_n(10);
        let t9 = t8.mul(t7);
        let t10 = t9.sq_n(20);
        let t11 = t10.mul(t9);
        let t12 = t11.sq_n(10);
        let t13 = t12.mul(t7);
        let t14 = t13.sq_n(50);
        let t15 = t14.mul(t13);
        let t16 = t15.sq_n(100);
        let t17 = t16.mul(t15);
        let t18 = t17.sq_n(50);
        let t19 = t18.mul(t13);
        let t20 = t19.sq_n(2);
        t20.mul(self)
    }

    /// `self^(p - 2)` multiplicative inverse
    fn invert(self) -> Self {
        let t0 = self.sq();
        let t1 = t0.sq_n(2);
        let t2 = self.mul(t1);
        let t3 = t0.mul(t2);
        let t4 = t3.sq();
        let t5 = t2.mul(t4);
        let t6 = t5.sq_n(5);
        let t7 = t6.mul(t5);
        let t8 = t7.sq_n(10);
        let t9 = t8.mul(t7);
        let t10 = t9.sq_n(20);
        let t11 = t10.mul(t9);
        let t12 = t11.sq_n(10);
        let t13 = t12.mul(t7);
        let t14 = t13.sq_n(50);
        let t15 = t14.mul(t13);
        let t16 = t15.sq_n(100);
        let t17 = t16.mul(t15);
        let t18 = t17.sq_n(50);
        let t19 = t18.mul(t13);
        let t20 = t19.sq_n(5);
        t20.mul(t3)
    }
}

// d = -121665 / 121666 mod p
const EDWARDS_D: Fe = Fe([
    0x034dca135978a3,
    0x01a8283b156ebd,
    0x05e7a26001c029,
    0x0739c663a03cbb,
    0x052036cee2b6ff,
]);

// 2 * d mod p
const EDWARDS_D2: Fe = Fe([
    0x0699426b2f159,
    0x035050762add7a,
    0x03cf44c0038052,
    0x06738cc7407977,
    0x02406d9dc56dff,
]);

// sqrt(-1) mod p = 2^((p-1)/4) mod p
const SQRT_M1: Fe = Fe([
    0x061b274a0ea0b0,
    0x00d5a5fc8f189d,
    0x07ef5e9cbd0c60,
    0x078595a6804c9e,
    0x02b8324804fc1d,
]);

// Basepoint B (x, y)
const BASE_X: Fe = Fe([
    0x025d529869a216,
    0x07462d47862b97,
    0x01d9e0f2d21479,
    0x05e42442423438,
    0x0216936d3cd6e5,
]);

const BASE_Y: Fe = Fe([
    0x06666666666658,
    0x04cccccccccccc,
    0x01999999999999,
    0x03333333333333,
    0x06666666666666,
]);

// Wait: verify BASE_X, BASE_Y, EDWARDS_D, EDWARDS_D2, SQRT_M1 dynamically or compute cleanly!
// Actually let's check: computing EDWARDS_D, SQRT_M1, BASE_Y, BASE_X from tiny exact integers at runtime
// or verifying in unit tests ensures zero transcription typos! Even better, let's compute them cleanly:
fn edwards_d() -> Fe {
    // -121665 / 121666 mod p
    let num = Fe([121665, 0, 0, 0, 0]).neg();
    let den = Fe([121666, 0, 0, 0, 0]).invert();
    num.mul(den)
}

fn sqrt_m1() -> Fe {
    // 2^((p-1)/4) mod p: p = 2^255 - 19 -> (p-1)/4 = 2^253 - 5 = 2*(2^252 - 3) + 1
    let two = Fe([2, 0, 0, 0, 0]);
    let t = two.pow22523(); // 2^(2^252 - 3)
    t.sq().mul(two)
}

fn base_point() -> ExtPoint {
    // y = 4 / 5 mod p
    let y = Fe([4, 0, 0, 0, 0]).mul(Fe([5, 0, 0, 0, 0]).invert());
    // x = sqrt((y^2 - 1) / (d*y^2 + 1)) with even x (sign bit 0)
    let yy = y.sq();
    let u = yy.sub(Fe::ONE);
    let v = edwards_d().mul(yy).add(Fe::ONE);
    let (_, mut x) = sqrt_ratio_i(u, v);
    if (x.to_bytes()[0] & 1) != 0 {
        x = x.neg();
    }
    let _ = (EDWARDS_D, EDWARDS_D2, SQRT_M1, BASE_X, BASE_Y);
    ExtPoint {
        x,
        y,
        z: Fe::ONE,
        t: x.mul(y),
    }
}

fn sqrt_ratio_i(u: Fe, v: Fe) -> (bool, Fe) {
    let v3 = v.sq().mul(v);
    let v7 = v3.sq().mul(v);
    let mut r = u.mul(v3).mul(u.mul(v7).pow22523());
    let check = v.mul(r.sq());
    if check.eq_mod_p(u) {
        return (true, r);
    }
    let neg_u = u.neg();
    if check.eq_mod_p(neg_u) {
        r = r.mul(sqrt_m1());
        return (true, r);
    }
    (false, r)
}

#[derive(Clone, Copy)]
struct ExtPoint {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl ExtPoint {
    const IDENTITY: Self = Self {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ONE,
        t: Fe::ZERO,
    };

    fn decompress(bytes: &[u8; 32]) -> Option<Self> {
        let sign = bytes[31] >> 7;
        let y = Fe::from_bytes(bytes);
        let yy = y.sq();
        let u = yy.sub(Fe::ONE);
        let v = edwards_d().mul(yy).add(Fe::ONE);
        let (ok, mut x) = sqrt_ratio_i(u, v);
        if !ok {
            return None;
        }
        if x.is_zero() && sign == 1 {
            return None;
        }
        if (x.to_bytes()[0] & 1) != sign {
            x = x.neg();
        }
        Some(Self {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(y),
        })
    }

    fn compress(self) -> [u8; 32] {
        let z_inv = self.z.invert();
        let x = self.x.mul(z_inv);
        let y = self.y.mul(z_inv);
        let mut s = y.to_bytes();
        s[31] |= (x.to_bytes()[0] & 1) << 7;
        s
    }

    fn add(self, rhs: Self, d2: Fe) -> Self {
        let a = self.y.sub(self.x).mul(rhs.y.sub(rhs.x));
        let b = self.y.add(self.x).mul(rhs.y.add(rhs.x));
        let c = self.t.mul(d2).mul(rhs.t);
        let d = self.z.mul(rhs.z);
        let d = d.add(d);
        let e = b.sub(a);
        let f = d.sub(c);
        let g = d.add(c);
        let h = b.add(a);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    fn double(self) -> Self {
        let a = self.x.sq();
        let b = self.y.sq();
        let c = self.z.sq();
        let c = c.add(c);
        let h = a.add(b);
        let e = h.sub(self.x.add(self.y).sq());
        let g = a.sub(b);
        let f = c.add(g);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    fn scalar_mul(self, scalar: &[u8; 32]) -> Self {
        let d2 = edwards_d().add(edwards_d());
        let mut acc = Self::IDENTITY;
        for byte_idx in (0..32).rev() {
            let byte = scalar[byte_idx];
            for bit in (0..8).rev() {
                acc = acc.double();
                if ((byte >> bit) & 1) != 0 {
                    acc = acc.add(self, d2);
                }
            }
        }
        acc
    }
}

/// Returns `true` iff the 32-byte compressed Edwards Y coordinate lies on Ed25519 (Curve25519).
/// Solana PDAs MUST NOT lie on the curve (`is_on_curve == false`).
pub fn is_on_curve(bytes: &[u8; 32]) -> bool {
    ExtPoint::decompress(bytes).is_some()
}

// Ed25519 group order L = 2^252 + 27742317777372353535851937790883648493 (little-endian bytes).
const L_BYTES: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

// Barrett/shift-subtract mod L on 64-byte little-endian integer (512 bits).
fn sc_reduce64(s: &[u8; 64]) -> [u8; 32] {
    // Represent as 64 bytes -> bit-by-bit polynomial reduction mod L over 512 bits (exact, ~30 lines).
    let mut rem = [0u16; 33];
    for bit_idx in (0..512).rev() {
        // Double rem (shift left by 1)
        let mut carry = ((s[bit_idx / 8] >> (bit_idx % 8)) & 1) as u16;
        for limb in &mut rem {
            let v = (*limb << 1) | carry;
            *limb = v & 0xff;
            carry = v >> 8;
        }
        // If rem >= L, subtract L
        if cmp_le_33(&rem, &L_BYTES) != core::cmp::Ordering::Less {
            sub_in_place_33(&mut rem, &L_BYTES);
        }
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = rem[i] as u8;
    }
    out
}

fn cmp_le_33(a: &[u16; 33], l: &[u8; 32]) -> core::cmp::Ordering {
    if a[32] != 0 {
        return core::cmp::Ordering::Greater;
    }
    for i in (0..32).rev() {
        let av = a[i] as u8;
        if av < l[i] {
            return core::cmp::Ordering::Less;
        }
        if av > l[i] {
            return core::cmp::Ordering::Greater;
        }
    }
    core::cmp::Ordering::Equal
}

fn sub_in_place_33(a: &mut [u16; 33], l: &[u8; 32]) {
    let mut borrow: i32 = 0;
    for i in 0..32 {
        let diff = (a[i] as i32) - (l[i] as i32) - borrow;
        if diff < 0 {
            a[i] = (diff + 256) as u16;
            borrow = 1;
        } else {
            a[i] = diff as u16;
            borrow = 0;
        }
    }
    a[32] = ((a[32] as i32) - borrow) as u16;
}

/// Computes `(a + b * c) mod L` for 32-byte little-endian scalars.
fn sc_muladd(a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
    let mut prod = [0u16; 64];
    for i in 0..32 {
        let mut carry = 0u32;
        for j in 0..32 {
            let v = (prod[i + j] as u32) + (b[i] as u32) * (c[j] as u32) + carry;
            prod[i + j] = (v & 0xff) as u16;
            carry = v >> 8;
        }
        prod[i + 32] += carry as u16;
    }
    let mut carry = 0u16;
    for i in 0..32 {
        let v = prod[i] + (a[i] as u16) + carry;
        prod[i] = v & 0xff;
        carry = v >> 8;
    }
    let mut idx = 32;
    while carry != 0 && idx < 64 {
        let v = prod[idx] + carry;
        prod[idx] = v & 0xff;
        carry = v >> 8;
        idx += 1;
    }
    let mut wide = [0u8; 64];
    for i in 0..64 {
        wide[i] = prod[i] as u8;
    }
    sc_reduce64(&wide)
}

fn clamp_scalar(h: &[u8; 64]) -> [u8; 32] {
    let mut a = [0u8; 32];
    a.copy_from_slice(&h[..32]);
    a[0] &= 248;
    a[31] &= 127;
    a[31] |= 64;
    a
}

/// Derives the 32-byte Ed25519 public key from a 32-byte private seed (matches Solana `[u8; 64]` keypair bytes `[0..32]`).
pub fn pubkey_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    let h = sha512(seed);
    let a = clamp_scalar(&h);
    base_point().scalar_mul(&a).compress()
}

/// Signs `message` with a 32-byte Ed25519 private seed using deterministic RFC 8032 SHA-512 signing.
pub fn sign(seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
    let h = sha512(seed);
    let a = clamp_scalar(&h);
    let prefix = &h[32..64];
    let pubkey = base_point().scalar_mul(&a).compress();

    let mut r_hasher = Sha512::new();
    r_hasher.update(prefix);
    r_hasher.update(message);
    let r = sc_reduce64(&r_hasher.finalize());

    let r_point = base_point().scalar_mul(&r).compress();

    let mut k_hasher = Sha512::new();
    k_hasher.update(&r_point);
    k_hasher.update(&pubkey);
    k_hasher.update(message);
    let k = sc_reduce64(&k_hasher.finalize());

    let s = sc_muladd(&r, &k, &a);

    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_point);
    sig[32..].copy_from_slice(&s);
    sig
}

/// Verifies an RFC 8032 Ed25519 signature over `message`.
pub fn verify(pubkey: &[u8; 32], message: &[u8], sig: &[u8; 64]) -> bool {
    let Some(a_point) = ExtPoint::decompress(pubkey) else {
        return false;
    };
    let mut r_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&sig[..32]);
    let Some(r_point) = ExtPoint::decompress(&r_bytes) else {
        return false;
    };
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&sig[32..]);
    // Reject non-canonical S >= L.
    for i in (0..32).rev() {
        if s_bytes[i] < L_BYTES[i] {
            break;
        }
        if s_bytes[i] > L_BYTES[i] {
            return false;
        }
        if i == 0 {
            return false;
        }
    }

    let mut k_hasher = Sha512::new();
    k_hasher.update(&r_bytes);
    k_hasher.update(pubkey);
    k_hasher.update(message);
    let k = sc_reduce64(&k_hasher.finalize());

    let d2 = edwards_d().add(edwards_d());
    let sb = base_point().scalar_mul(&s_bytes);
    let rhs = r_point.add(a_point.scalar_mul(&k), d2);
    sb.compress() == rhs.compress()
}
