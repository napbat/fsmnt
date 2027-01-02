//! The serial port, and the end of the virtual machine.

#![expect(unsafe_code, reason = "only assembly reaches a port")]

use core::arch::asm;
use core::fmt::{self, Write as _};

/// The data register of the first serial port. QEMU always takes a byte.
const SERIAL: u16 = 0x3f8;
/// The device `isa-debug-exit`.
const EXIT: u16 = 0xf4;

/// The result of the check. QEMU ends with the exit status `2 * status + 1`.
#[derive(Clone, Copy)]
pub(super) enum Status {
    Good = 0x10,
    Bad = 0x11,
}

struct Serial;

impl fmt::Write for Serial {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for byte in text.bytes() {
            out(SERIAL, byte);
        }
        Ok(())
    }
}

fn out(port: u16, value: u8) {
    // SAFETY: Both ports belong to a device that only takes the byte. The kernel
    // has no other user of them.
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack, preserves_flags));
    }
}

pub(super) fn print(text: fmt::Arguments<'_>) {
    // `Serial` has no error.
    let _ = Serial.write_fmt(text);
}

/// Ends the virtual machine.
pub(super) fn exit(status: Status) -> ! {
    out(EXIT, status as u8);
    loop {
        // SAFETY: Interrupts are off, so the processor stops here. This is the
        // end if the machine does not have the device.
        unsafe { asm!("hlt", options(nomem, nostack, preserves_flags)) };
    }
}
