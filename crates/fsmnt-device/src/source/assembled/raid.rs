//! Where a RAID puts each chunk, and how it gets back a lost one.

use fsmnt_parser_core::block_map::{ParityLayout, SecondParity, Syndrome};
use fsmnt_parser_core::io::Result;

/// The columns that one piece of data needs in its stripe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Stripe {
    /// The number of the stripe, which is also the one of the chunk in each
    /// column.
    pub(super) row: u64,
    pub(super) data: usize,
    pub(super) p: usize,
    /// Only RAID 6 has it.
    pub(super) q: Option<usize>,
}

/// The place of the parity in each stripe.
#[derive(Clone, Copy, Debug)]
pub(super) struct Rotation {
    pub(super) layout: ParityLayout,
    pub(super) first_stripe: u64,
    pub(super) columns: usize,
}

impl Rotation {
    /// Finds the data chunk `chunk` of a RAID with one parity column.
    pub(super) fn with_parity(self, chunk: u64) -> Stripe {
        let (row, index) = divide(chunk, self.columns - 1);
        let p = self.parity_column(row, self.columns - 1);
        let data = if self.is_symmetric() {
            (p + 1 + index) % self.columns
        } else {
            index + usize::from(index >= p)
        };
        Stripe {
            row,
            data,
            p,
            q: None,
        }
    }

    /// Finds the data chunk `chunk` of a RAID with two parity columns.
    pub(super) fn with_double_parity(self, second: SecondParity, chunk: u64) -> Stripe {
        let columns = self.columns;
        let (row, index) = divide(chunk, columns - 2);
        match second {
            SecondParity::AfterP => {
                let p = self.parity_column(row, columns - 2);
                let q = (p + 1) % columns;
                let data = if self.is_symmetric() {
                    (p + 2 + index) % columns
                } else if q == 0 {
                    // Q went round to the first column.
                    index + 1
                } else {
                    index + 2 * usize::from(index >= p)
                };
                Stripe {
                    row,
                    data,
                    p,
                    q: Some(q),
                }
            }
            SecondParity::BeforeP => {
                let p = self.parity_column(row, columns - 1);
                Stripe {
                    row,
                    data: (p + 1 + index) % columns,
                    p,
                    q: Some((p + columns - 1) % columns),
                }
            }
            SecondParity::LastColumn => {
                let others = Self {
                    columns: columns - 1,
                    ..self
                };
                Stripe {
                    q: Some(columns - 1),
                    ..others.with_parity(chunk)
                }
            }
        }
    }

    fn is_symmetric(self) -> bool {
        matches!(
            self.layout,
            ParityLayout::LeftSymmetric | ParityLayout::RightSymmetric
        )
    }

    fn parity_column(self, row: u64, last: usize) -> usize {
        let (_, turn) = divide(self.first_stripe + row, self.columns);
        match self.layout {
            ParityLayout::LeftAsymmetric | ParityLayout::LeftSymmetric => self.columns - 1 - turn,
            ParityLayout::RightAsymmetric | ParityLayout::RightSymmetric => turn,
            ParityLayout::First => 0,
            ParityLayout::Last => last,
        }
    }
}

/// Divides by a number of columns, which is not zero.
pub(super) fn divide(value: u64, columns: usize) -> (u64, usize) {
    let divisor = u64::try_from(columns).expect("a number of columns fits u64");
    let rest = usize::try_from(value % divisor).expect("the rest is below the number of columns");
    (value / divisor, rest)
}

/// The space for two columns while [`rebuild`] works.
pub(super) struct Scratch<'b> {
    pub(super) column: &'b mut [u8],
    pub(super) sum: &'b mut [u8],
}

/// Gets back the data of `stripe` from the same bytes of the other columns.
///
/// `read` fills a slice from a column, and returns `false` if the column is lost.
/// All slices have the same length. Returns `false` if too many columns are lost.
///
/// # Errors
///
/// Returns the error of `read`, which is not one of the column.
pub(super) fn rebuild(
    stripe: Stripe,
    syndrome: Syndrome,
    columns: usize,
    mut read: impl FnMut(usize, &mut [u8]) -> Result<bool>,
    scratch: Scratch<'_>,
    output: &mut [u8],
) -> Result<bool> {
    let Scratch { column: bytes, sum } = scratch;
    let is_parity = |column: usize| column == stripe.p || Some(column) == stripe.q;

    // The parity is the XOR of all data.
    let has_p = read(stripe.p, output)?;
    if has_p {
        let mut is_complete = true;
        for column in (0..columns).filter(|column| !is_parity(*column) && *column != stripe.data) {
            if !read(column, bytes)? {
                is_complete = false;
                break;
            }
            add(output, bytes);
        }
        if is_complete {
            return Ok(true);
        }
    }

    // Q is the sum of g^i * D(i). With P, it gives back a second column y:
    // the sums below become P = D(x) + D(y) and Q = g^x * D(x) + g^y * D(y).
    let Some(q) = stripe.q else {
        return Ok(false);
    };
    if !read(q, sum)? || has_p && !read(stripe.p, output)? {
        return Ok(false);
    }
    let (mut power, mut lost_power, mut second_power) = (1, 0, None);
    let first = match syndrome {
        Syndrome::AfterQ => q + 1,
        Syndrome::ByColumn => 0,
    };
    for step in 0..columns {
        let column = (first + step) % columns;
        if is_parity(column) {
            if syndrome == Syndrome::ByColumn {
                power = multiply(power, 2);
            }
            continue;
        }
        if column == stripe.data {
            lost_power = power;
        } else if read(column, bytes)? {
            add_product(sum, bytes, power);
            add(output, bytes);
        } else if has_p && second_power.is_none() {
            second_power = Some(power);
        } else {
            return Ok(false);
        }
        power = multiply(power, 2);
    }
    let mut factor = lost_power;
    if let Some(second_power) = second_power {
        add_product(sum, output, second_power);
        factor ^= second_power;
    }
    output.fill(0);
    add_product(output, sum, inverse(factor));
    Ok(true)
}

/// Adds in the field of 256 elements, which is an XOR.
fn add(sum: &mut [u8], bytes: &[u8]) {
    for (sum, byte) in sum.iter_mut().zip(bytes) {
        *sum ^= byte;
    }
}

fn add_product(sum: &mut [u8], bytes: &[u8], factor: u8) {
    let mut products = [0; 256];
    for (product, byte) in products.iter_mut().zip(0..=u8::MAX) {
        *product = multiply(byte, factor);
    }
    for (sum, byte) in sum.iter_mut().zip(bytes) {
        *sum ^= products[usize::from(*byte)];
    }
}

/// Multiplies in the field of RAID 6, with the polynomial `0x11D`.
fn multiply(mut left: u8, mut right: u8) -> u8 {
    let mut product = 0;
    while right != 0 {
        if right & 1 != 0 {
            product ^= left;
        }
        let carry = left & 0x80 != 0;
        left <<= 1;
        if carry {
            left ^= 0x1D;
        }
        right >>= 1;
    }
    product
}

/// Each element except zero has `x^255 = 1`, so `x^254` is its inverse.
fn inverse(value: u8) -> u8 {
    (0..254).fold(1, |power, _| multiply(power, value))
}
