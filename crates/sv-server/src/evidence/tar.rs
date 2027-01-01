//! A tar file in the ustar form, as far as the evidence file needs it: short plain names, regular files.
use std::io::{self, Read, Write};

const BLOCK: usize = 512;

/// One file. `data` must give exactly `size` bytes.
pub(super) fn file(
    out: &mut dyn Write,
    name: &str,
    size: u64,
    seconds: u64,
    data: &mut dyn Read,
) -> io::Result<()> {
    if name.len() > 99 || size >= 1 << 33 {
        return Err(io::Error::other("does not fit a tar header"));
    }
    let mut head = [0u8; BLOCK];
    let mut set = |at: usize, text: &str| {
        for (to, from) in head.iter_mut().skip(at).zip(text.bytes()) {
            *to = from;
        }
    };
    set(0, name);
    set(100, "0000644");
    set(108, "0000000");
    set(116, "0000000");
    set(124, &format!("{size:011o}"));
    set(136, &format!("{:011o}", seconds.min((1 << 33) - 1)));
    // The sum counts its own field as spaces.
    set(148, "        ");
    set(156, "0");
    set(257, "ustar");
    set(263, "00");
    let sum: u32 = head.iter().map(|b| u32::from(*b)).sum();
    let sum = format!("{sum:06o}\0 ");
    for (to, from) in head.iter_mut().skip(148).zip(sum.bytes()) {
        *to = from;
    }
    out.write_all(&head)?;
    if io::copy(&mut data.take(size), out)? != size {
        return Err(io::Error::other("shorter than its header says"));
    }
    let rest = (size % BLOCK as u64) as usize;
    if rest != 0 {
        out.write_all(&[0; BLOCK][rest..])?;
    }
    Ok(())
}

pub(super) fn end(out: &mut dyn Write) -> io::Result<()> {
    out.write_all(&[0; 2 * BLOCK])
}
