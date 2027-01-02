use std::sync::Barrier;
use std::thread;

use super::*;

#[test]
fn no_change_is_lost_and_no_reader_sees_a_part_of_one() {
    let lock = Lock::new(Locks::DEFAULT, LockRank::Metadata, (0_u32, 0_u32)).expect("lock");
    thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                for _ in 0..2000 {
                    let mut value = lock.lock();
                    value.0 += 1;
                    thread::yield_now();
                    value.1 += 1;
                }
            });
            scope.spawn(|| {
                for _ in 0..2000 {
                    let value = lock.share();
                    assert_eq!(value.0, value.1);
                }
            });
        }
    });
    assert_eq!(*lock.share(), (8000, 8000));
}

#[test]
fn threads_share_a_value_at_the_same_time() {
    let lock = Lock::new(Locks::DEFAULT, LockRank::Metadata, ()).expect("lock");
    let all_inside = Barrier::new(4);
    thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                let _guard = lock.share();
                all_inside.wait();
            });
        }
    });
}

#[test]
fn a_lock_opens_after_a_panic() {
    let lock = Lock::new(Locks::DEFAULT, LockRank::Metadata, 1).expect("lock");
    let result = thread::scope(|scope| {
        scope
            .spawn(|| {
                let _guard = lock.lock();
                panic!("planned");
            })
            .join()
    });
    assert!(result.is_err());
    assert_eq!(*lock.lock(), 1);
}
