//! The start and the end of the kernel.

mod boot;
mod changes;
mod console;
mod examine;
mod heap;
mod image;
mod locks;
mod managed;
mod requests;
mod sectors;
mod stack;
mod volumes;
mod writes;

use core::panic::PanicInfo;

use heap::Heap;

#[global_allocator]
static HEAP: Heap = Heap::new();

/// The start code calls this one time, on the stack of [`stack`].
extern "C" fn main() -> ! {
    sectors::check();
    volumes::check();
    examine::finish();
    console::print(format_args!("all is well\n"));
    console::exit(console::Status::Good)
}

/// A failed allocation without an error also comes here.
#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    console::print(format_args!("{info}\n"));
    console::exit(console::Status::Bad)
}
