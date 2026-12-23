use core::panic::AssertUnwindSafe;
use std::panic::{catch_unwind, panic_any};

use super::Steps;

/// What an operation gave, such as a stream whose task panics when it is
/// reset.
struct Output;

impl Drop for Output {
    fn drop(&mut self) {
        panic_any("output");
    }
}

#[test]
fn an_output_that_nobody_gets_does_not_join_the_panic_of_a_step() {
    let panic = catch_unwind(AssertUnwindSafe(|| {
        let mut steps = Steps::new();
        steps.run(|| panic_any("step"));
        steps.finish_with(Ok(Output))
    }))
    .map(core::mem::forget)
    .unwrap_err();
    assert_eq!(panic.downcast_ref(), Some(&"step"));
}

#[test]
fn an_operation_in_a_destructor_that_unwinds_gives_its_output() {
    struct Operates<'a>(&'a mut Option<u8>);
    impl Drop for Operates<'_> {
        fn drop(&mut self) {
            let mut steps = Steps::new();
            steps.run(|| panic_any("step"));
            *self.0 = Some(steps.finish_with(Ok(7)));
        }
    }
    let mut output = None;
    let panic = catch_unwind(AssertUnwindSafe(|| {
        let _operates = Operates(&mut output);
        panic_any("before");
    }))
    .unwrap_err();
    assert_eq!(panic.downcast_ref(), Some(&"before"));
    assert_eq!(output, Some(7));
}
