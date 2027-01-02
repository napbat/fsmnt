//! Where a RAID puts each chunk, and how it gets back a lost one.

use fsmnt_parser_core::block_map::{ParityLayout, SecondParity, Syndrome};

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

/// Gets back the data of `stripe` from the same bytes of the other columns. A
/// column without bytes is lost.
///
/// Returns `None` if too many columns are lost.
pub(super) fn rebuild(
    stripe: Stripe,
    syndrome: Syndrome,
    columns: &[Option<Vec<u8>>],
    output: &mut [u8],
) -> Option<()> {
    let is_parity = |column: usize| column == stripe.p || Some(column) == stripe.q;
    let mut other_lost = (0..columns.len()).filter(|column| {
        *column != stripe.data && !is_parity(*column) && columns[*column].is_none()
    });
    let second = other_lost.next();
    if other_lost.next().is_some() {
        return None;
    }

    let p = columns[stripe.p].as_deref();
    if let (None, Some(p)) = (second, p) {
        // The parity is the XOR of all data.
        output.copy_from_slice(p);
        for (column, bytes) in columns.iter().enumerate() {
            if let Some(bytes) = bytes
                && !is_parity(column)
                && column != stripe.data
            {
                add(output, bytes);
            }
        }
        return Some(());
    }

    // Q is the sum of g^i * D(i).
    let q_column = stripe.q?;
    let q = columns[q_column].as_deref()?;
    let mut sum_q = q.to_vec();
    let mut sum_p = match second {
        Some(_) => Some(p?.to_vec()),
        None => None,
    };
    let (mut power, mut lost_power, mut second_power) = (1, 0, 0);
    let first = match syndrome {
        Syndrome::AfterQ => q_column + 1,
        Syndrome::ByColumn => 0,
    };
    for step in 0..columns.len() {
        let column = (first + step) % columns.len();
        if is_parity(column) {
            if syndrome == Syndrome::ByColumn {
                power = multiply(power, 2);
            }
            continue;
        }
        if column == stripe.data {
            lost_power = power;
        } else if Some(column) == second {
            second_power = power;
        } else if let Some(bytes) = &columns[column] {
            add_product(&mut sum_q, bytes, power);
            if let Some(sum) = &mut sum_p {
                add(sum, bytes);
            }
        }
        power = multiply(power, 2);
    }
    if let Some(sum) = &sum_p {
        // sum_p = D(x) + D(y) and sum_q = g^x * D(x) + g^y * D(y)
        add_product(&mut sum_q, sum, second_power);
    }
    output.fill(0);
    add_product(output, &sum_q, inverse(lost_power ^ second_power));
    Some(())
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
