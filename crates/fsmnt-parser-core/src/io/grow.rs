use alloc::vec::Vec;

/// Size of the first growth step of [`read_growing`], in bytes.
const FIRST_STEP: usize = 1024 * 1024;

/// Appends the bytes up to `end` to `buf`, which holds the start of a stream.
///
/// `end` is a value that the image states. The buffer at most doubles, and
/// only after the bytes before the new part are read. Thus a false value fails
/// at the first missing block and not in the allocator.
///
/// `read` gets a stream position and an output, and returns the number of
/// bytes that it wrote to the start of the output. Zero bytes end the stream,
/// and `buf` is then shorter than `end`.
///
/// # Errors
///
/// Returns the first error of `read`, or `out_of_memory()` if an allocation
/// fails. The content of `buf` is then unspecified.
pub fn read_growing<E>(
    buf: &mut Vec<u8>,
    end: usize,
    out_of_memory: impl Fn() -> E,
    mut read: impl FnMut(u64, &mut [u8]) -> Result<usize, E>,
) -> Result<(), E> {
    let mut filled = buf.len();
    while filled < end {
        if filled == buf.len() {
            let step = (end - filled).min(filled.max(FIRST_STEP));
            buf.try_reserve_exact(step).map_err(|_| out_of_memory())?;
            buf.resize(filled + step, 0);
        }
        let count = read(filled as u64, &mut buf[filled..])?;
        if count == 0 {
            buf.truncate(filled);
            break;
        }
        filled += count;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_reads_continue_until_the_stream_ends() {
        let source: Vec<u8> = (0..10).collect();
        let mut buf = source[..2].to_vec();
        read_growing(
            &mut buf,
            usize::MAX,
            || (),
            |position, output| {
                let start = usize::try_from(position).expect("test position fits usize");
                let count = (source.len() - start).min(3);
                output[..count].copy_from_slice(&source[start..start + count]);
                Ok(count)
            },
        )
        .expect("the source has no error");
        assert_eq!(buf, source);
    }
}
