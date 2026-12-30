fn test_usize_from_u32(value: u32) -> usize {
    usize::try_from(value).expect("test value fits usize")
}

fn test_u64_from_usize(value: usize) -> u64 {
    u64::try_from(value).expect("test value fits u64")
}

include!("logfile_tests/part_01.rs");
include!("logfile_tests/part_02.rs");
include!("logfile_tests/part_03.rs");
include!("logfile_tests/part_04.rs");
include!("logfile_tests/part_05.rs");
include!("logfile_tests/part_06.rs");
include!("logfile_tests/part_07.rs");
