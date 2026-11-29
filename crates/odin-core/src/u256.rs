//! Overflow-free 256-bit unsigned integer arithmetic for Q64.64 Whirlpool math (`no_std`).

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct U256(pub [u64; 4]);

impl U256 {
    pub const ZERO: Self = Self([0; 4]);
    pub const ONE: Self = Self([1, 0, 0, 0]);

    #[inline]
    pub const fn from_u128(v: u128) -> Self {
        Self([v as u64, (v >> 64) as u64, 0, 0])
    }

    #[inline]
    pub const fn to_u128(self) -> Option<u128> {
        if self.0[2] != 0 || self.0[3] != 0 {
            None
        } else {
            Some((self.0[0] as u128) | ((self.0[1] as u128) << 64))
        }
    }

    #[inline]
    pub const fn is_zero(self) -> bool {
        self.0[0] == 0 && self.0[1] == 0 && self.0[2] == 0 && self.0[3] == 0
    }

    pub const fn cmp_val(self, rhs: Self) -> core::cmp::Ordering {
        let mut i = 4;
        while i > 0 {
            i -= 1;
            if self.0[i] < rhs.0[i] {
                return core::cmp::Ordering::Less;
            }
            if self.0[i] > rhs.0[i] {
                return core::cmp::Ordering::Greater;
            }
        }
        core::cmp::Ordering::Equal
    }

    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        let mut i = 0;
        while i < 4 {
            let sum = (self.0[i] as u128) + (rhs.0[i] as u128) + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
            i += 1;
        }
        if carry != 0 {
            None
        } else {
            Some(Self(out))
        }
    }

    pub const fn checked_sub(self, rhs: Self) -> Option<Self> {
        let mut out = [0u64; 4];
        let mut borrow = 0i128;
        let mut i = 0;
        while i < 4 {
            let diff = (self.0[i] as i128) - (rhs.0[i] as i128) - borrow;
            if diff < 0 {
                out[i] = (diff + (1i128 << 64)) as u64;
                borrow = 1;
            } else {
                out[i] = diff as u64;
                borrow = 0;
            }
            i += 1;
        }
        if borrow != 0 {
            None
        } else {
            Some(Self(out))
        }
    }

    pub const fn shl(self, shift: u32) -> Self {
        if shift >= 256 {
            return Self::ZERO;
        }
        if shift == 0 {
            return self;
        }
        let word_shift = (shift / 64) as usize;
        let bit_shift = shift % 64;
        let mut out = [0u64; 4];
        let mut i = 0;
        while i < 4 {
            if i + word_shift < 4 {
                out[i + word_shift] |= self.0[i] << bit_shift;
            }
            if bit_shift != 0 && i + word_shift + 1 < 4 {
                out[i + word_shift + 1] |= self.0[i] >> (64 - bit_shift);
            }
            i += 1;
        }
        Self(out)
    }

    pub const fn shr(self, shift: u32) -> Self {
        if shift >= 256 {
            return Self::ZERO;
        }
        if shift == 0 {
            return self;
        }
        let word_shift = (shift / 64) as usize;
        let bit_shift = shift % 64;
        let mut out = [0u64; 4];
        let mut i = word_shift;
        while i < 4 {
            out[i - word_shift] |= self.0[i] >> bit_shift;
            if bit_shift != 0 && i > word_shift {
                out[i - word_shift - 1] |= self.0[i] << (64 - bit_shift);
            }
            i += 1;
        }
        Self(out)
    }

    pub const fn mul_u128(a: u128, b: u128) -> Self {
        let a_lo = a as u64 as u128;
        let a_hi = (a >> 64) as u64 as u128;
        let b_lo = b as u64 as u128;
        let b_hi = (b >> 64) as u64 as u128;

        let ll = a_lo * b_lo;
        let lh = a_lo * b_hi;
        let hl = a_hi * b_lo;
        let hh = a_hi * b_hi;

        let l0 = ll as u64;
        let mid1 = (ll >> 64) + (lh as u64 as u128) + (hl as u64 as u128);
        let l1 = mid1 as u64;
        let mid2 = (mid1 >> 64) + (lh >> 64) + (hl >> 64) + (hh as u64 as u128);
        let l2 = mid2 as u64;
        let l3 = ((mid2 >> 64) + (hh >> 64)) as u64;

        Self([l0, l1, l2, l3])
    }

    #[inline]
    pub const fn bit(&self, idx: u32) -> bool {
        let word = (idx / 64) as usize;
        let bit = idx % 64;
        ((self.0[word] >> bit) & 1) != 0
    }

    #[inline]
    pub fn set_bit(&mut self, idx: u32) {
        let word = (idx / 64) as usize;
        let bit = idx % 64;
        self.0[word] |= 1u64 << bit;
    }

    pub fn bits(&self) -> u32 {
        let mut i = 4;
        while i > 0 {
            i -= 1;
            if self.0[i] != 0 {
                return (i as u32) * 64 + (64 - self.0[i].leading_zeros());
            }
        }
        0
    }

    pub fn div_rem(self, divisor: Self) -> Option<(Self, Self)> {
        if divisor.is_zero() {
            return None;
        }
        if matches!(self.cmp_val(divisor), core::cmp::Ordering::Less) {
            return Some((Self::ZERO, self));
        }
        let mut quotient = Self::ZERO;
        let mut remainder = Self::ZERO;
        let top = self.bits();
        let mut i = top;
        while i > 0 {
            i -= 1;
            remainder = remainder.shl(1);
            if self.bit(i) {
                remainder.0[0] |= 1;
            }
            if !matches!(remainder.cmp_val(divisor), core::cmp::Ordering::Less) {
                remainder = remainder.checked_sub(divisor)?;
                quotient.set_bit(i);
            }
        }
        Some((quotient, remainder))
    }

    /// Integer square root `floor(sqrt(self))` up to `u128::MAX` (for 256-bit inputs, root fits in 128 bits).
    pub fn isqrt(self) -> u128 {
        if self.is_zero() {
            return 0;
        }
        let mut lo: u128 = 1;
        let mut hi: u128 = u128::MAX;
        let mut best: u128 = 1;
        while lo <= hi {
            let mid = lo + ((hi - lo) >> 1);
            let sq = Self::mul_u128(mid, mid);
            match sq.cmp_val(self) {
                core::cmp::Ordering::Less | core::cmp::Ordering::Equal => {
                    best = mid;
                    if mid == u128::MAX {
                        break;
                    }
                    lo = mid + 1;
                }
                core::cmp::Ordering::Greater => {
                    hi = mid - 1;
                }
            }
        }
        best
    }
}

pub fn mul_div_floor(a: u128, b: u128, c: u128) -> Option<u128> {
    if c == 0 {
        return None;
    }
    let prod = U256::mul_u128(a, b);
    let (q, _) = prod.div_rem(U256::from_u128(c))?;
    q.to_u128()
}

pub fn mul_div_ceil(a: u128, b: u128, c: u128) -> Option<u128> {
    if c == 0 {
        return None;
    }
    let prod = U256::mul_u128(a, b);
    let (q, r) = prod.div_rem(U256::from_u128(c))?;
    let q128 = q.to_u128()?;
    if r.is_zero() {
        Some(q128)
    } else {
        q128.checked_add(1)
    }
}

/// Integer `floor(sqrt(x))` for `u128`.
pub fn isqrt_u128(x: u128) -> u128 {
    U256::from_u128(x).isqrt()
}

/// Integer `floor(sqrt(x))` for `u64`.
pub fn isqrt_u64(x: u64) -> u64 {
    if x == 0 {
        return 0;
    }
    let mut r = x;
    let mut s = (x >> 1) + 1;
    while s < r {
        r = s;
        s = (x / r + r) >> 1;
    }
    r
}
